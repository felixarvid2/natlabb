//! SSH-servern: protokoll, inloggning och gränser. Körs i Nätlabbs vanliga
//! process, i en egen tråd. Lösenord eller publik nyckel, bara en
//! `session`-kanal med skal, `exec` eller (med `ip scp server enable`) `scp`
//! och pty: ingen vidarebefordran, ingen agent, X11 eller miljö. Inloggningen
//! går till de lokala användarna eller till AAA-servrar (se [`crate::aaa`]).
//!
//! Servern rör inte ritningen själv. Ändringar, sparningar och loggrader går
//! som [`Ask`] till den som äger ritningen (fönstret eller [`super::headless`]).

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use russh::keys::ssh_key::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session as SshSession};
use russh::{Channel, ChannelId, ChannelMsg, MethodKind, MethodSet, Pty};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch};

use super::audit::{self, Outcome, Record};
use super::cli::{By, Cli, Host};
use super::scp;
use crate::aaa::client::{Ask as AaaAsk, Granted, Relay, Who};
use crate::aaa::{Aaa, Server as AaaServer, tacacs as tac};
use crate::control::Edit;
use crate::exec::Executor;
use crate::i18n::{tr, trf};
use crate::ios;
use crate::model::{NodeId, SshUser, Topology};
use crate::prognat::netconf;
use crate::prognat::service::{Client, Datastore};

/// Så länge får inloggningen ta.
pub const LOGIN_SECS: u64 = 30;
/// Avvisade försök per förbindelse, nycklar och `none` inräknade.
const REJECTS_MAX: usize = AUTH_TRIES + 6;
/// Bokföringsposter som väntar på att skickas.
const ACCOUNTING_QUEUE: usize = 256;
/// Lösenordsförsök per förbindelse.
pub const AUTH_TRIES: usize = 3;
/// Väntan efter ett fel lösenord.
pub const REJECT_WAIT: Duration = Duration::from_secs(2);
/// Samtidiga sessioner på en enhet (som `line vty 0 4`).
pub const SESSIONS_MAX: usize = 5;
/// Så länge får en session vara tyst (som `exec-timeout 10`).
const IDLE: Duration = Duration::from_secs(600);
/// Så länge får klienten låta bli att ta emot utskriften.
const OUTPUT_WAIT: Duration = Duration::from_secs(60);
/// Samtidiga RESTCONF- och gNMI-begäranden på en enhet.
pub const API_SESSIONS_MAX: usize = 16;
/// Förbindelser på en gång, och oinloggade från en och samma adress.
const CONNECTIONS_MAX: usize = 32;
/// Platser som bara den egna datorn får använda, så att labbet inte kan
/// stänga ute den.
const LOCAL_EXTRA: usize = 8;
const PENDING_PER_ADDRESS: usize = 8;
/// Så länge väntar en session på programmet.
const ASK_WAIT: Duration = Duration::from_secs(120);
/// Svaret till en session som har kopplats ner.
pub const ENDED: &str = "% Sessionen är avslutad.";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lika lösenord, i samma tid vad de än innehåller.
pub fn same_secret(a: &str, b: &str) -> bool {
    let hash = |s: &str| ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    let (x, y) = (hash(a), hash(b));
    x.as_ref()
        .iter()
        .zip(y.as_ref())
        .fold(0u8, |d, (a, b)| d | (a ^ b))
        == 0
}

/// Får `user` logga in? Alla användare jämförs, så att tiden inte röjer vem
/// som finns.
pub fn check_login<'a>(users: &'a [SshUser], user: &str, password: &str) -> Option<&'a SshUser> {
    let mut found = None;
    for u in users {
        let name = same_secret(&u.name, user);
        let pass = same_secret(&u.password, password);
        if name && pass && !u.password.is_empty() {
            found = Some(u);
        }
    }
    found
}

/// Utelåsning efter upprepade fel: per adress och enhet, och för enheten.
#[derive(Default)]
pub struct Lockout {
    fails: HashMap<(NodeId, IpAddr), Vec<Instant>>,
}

impl Lockout {
    /// Fel inom [`Self::WINDOW`] som stänger ute en adress respektive alla.
    pub const PER_ADDRESS: usize = 5;
    pub const PER_DEVICE: usize = 30;
    pub const WINDOW: Duration = Duration::from_secs(300);

    fn prune(&mut self, now: Instant) {
        self.fails.retain(|_, v| {
            v.retain(|t| now.saturating_duration_since(*t) < Self::WINDOW);
            !v.is_empty()
        });
    }

    pub fn locked(&mut self, device: NodeId, from: IpAddr, now: Instant) -> bool {
        self.prune(now);
        let own = self.fails.get(&(device, from)).map_or(0, Vec::len);
        let all: usize = self
            .fails
            .iter()
            .filter(|((d, _), _)| *d == device)
            .map(|(_, v)| v.len())
            .sum();
        own >= Self::PER_ADDRESS || (all >= Self::PER_DEVICE && !from.is_loopback())
    }

    pub fn fail(&mut self, device: NodeId, from: IpAddr, now: Instant) {
        let v = self.fails.entry((device, from)).or_default();
        if v.len() < Self::PER_DEVICE {
            v.push(now);
        }
    }
}

/// Vad som hände, för loggfliken och loggservern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Login,
    Denied,
    Locked,
    Logout,
    EnableDenied,
    /// Ett kommando (till loggservern; loggfönstret har dem redan).
    Command,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub device: NodeId,
    /// Redan rensat: det klienten skrev är opålitligt.
    pub user: String,
    pub peer: String,
    pub what: What,
    /// Kommandot, maskerat. Tomt utom för [`What::Command`].
    pub command: String,
}

impl Event {
    /// Raden i loggfliken.
    pub fn text(&self, device: &str) -> String {
        let (user, peer) = (&self.user, &self.peer);
        match self.what {
            What::Login => trf(format!("SSH: {user} loggade in på {device} från {peer}.")),
            What::Denied => trf(format!(
                "SSH: inloggning nekad för {user} på {device} från {peer}."
            )),
            What::Locked => trf(format!(
                "SSH: {peer} är utelåst från {device} efter upprepade fel."
            )),
            What::Logout => trf(format!("SSH: {user} loggade ut från {device}.")),
            What::EnableDenied => trf(format!("SSH: fel enable-lösenord av {user} på {device}.")),
            What::Command => {
                let command = &self.command;
                trf(format!("SSH: {user} körde {command} på {device}."))
            }
        }
    }

    /// Raden till loggservern (bara ASCII).
    pub fn syslog(&self, device: &str) -> String {
        let what = match self.what {
            What::Login => "login ok",
            What::Denied => "login denied",
            What::Locked => "login locked out",
            What::Logout => "logout",
            What::EnableDenied => "enable denied",
            What::Command => "command",
        };
        let mut text = format!("{what}: user {} from {} on {device}", self.user, self.peer);
        if !self.command.is_empty() {
            text.push_str(": ");
            text.push_str(&self.command);
        }
        text.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || " ._:-".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .take(200)
            .collect()
    }

    /// Kommandot som skickar raden till enhetens loggserver, om den har en.
    pub fn syslog_argv(&self, built: &Topology) -> Option<Vec<String>> {
        let device = built.node(self.device)?;
        let node = built.node(super::relay_node(built, self.device)?)?;
        let server = crate::syslog::target(node)?;
        let mut argv: Vec<String> = ["ip", "netns", "exec", node.netns()?].map(String::from).to_vec();
        argv.extend(super::logger_argv(server, &self.syslog(&device.name)));
        Some(argv)
    }
}

/// Det servern ber ägaren av ritningen om.
pub enum Ask {
    Apply {
        by: By,
        edits: Vec<Edit>,
        note: String,
        reply: Sender<Result<String, String>>,
    },
    Save {
        by: By,
        reply: Sender<Result<String, String>>,
    },
    /// `startup-config`: enhetens inställningar i den sparade labbfilen.
    Startup {
        by: By,
        reply: Sender<Result<String, String>>,
    },
    Log(Event),
}

#[derive(Default)]
struct View {
    topo: Arc<Topology>,
    built: Option<Arc<Topology>>,
    exec: Option<Executor>,
}

/// Det sessionen loggade in med. Ändras något av det är den inte giltig längre.
#[derive(Clone)]
struct Login {
    granted: Granted,
    enable_secret: String,
}

impl Login {
    fn name(&self) -> &str {
        match &self.granted.who {
            Who::Local(u) => &u.name,
            Who::Remote { name, .. } => name,
        }
    }

    /// Gäller inloggningen fortfarande? `enable secret` spelar bara roll för
    /// den som behöver det för att få `#`.
    fn holds(&self, cfg: &DeviceCfg) -> bool {
        let who = match &self.granted.who {
            Who::Local(u) => cfg.users.contains(u),
            Who::Remote { server, radius, .. } => cfg.aaa.new_model && cfg.aaa.uses(server, *radius),
        };
        who && (self.granted.privilege >= 15 || self.enable_secret == cfg.enable_secret)
    }
}

/// En bokföringspost på väg till en TACACS+-server.
struct Booking {
    relay: Relay,
    servers: Vec<AaaServer>,
    request: tac::Request,
    flags: u8,
}

struct Live {
    id: u64,
    /// `kill-session` väcker den som kopplar ner kanalen.
    kill: Arc<tokio::sync::Notify>,
    /// En NETCONF-session (bara de går att avsluta med `kill-session`).
    netconf: bool,
    login: Login,
    device: NodeId,
    line: usize,
    peer: String,
    used: Instant,
}

/// Länken mellan servern och programmet.
pub struct Broker {
    view: Mutex<View>,
    asks: Mutex<Sender<Ask>>,
    wake: Box<dyn Fn() + Send + Sync>,
    sessions: Mutex<Vec<Live>>,
    lockout: Mutex<Lockout>,
    started: Instant,
    next: AtomicU64,
    /// Enheterna som serveras just nu, och reläernas uid.
    devices: Mutex<(u32, Vec<DeviceCfg>)>,
    audit: Mutex<Arc<Mutex<audit::Log>>>,
    books: std::sync::mpsc::SyncSender<Booking>,
    /// NETCONF-lås på running: enhet till session.
    locks: Mutex<HashMap<NodeId, u64>>,
}

impl Broker {
    /// `wake` väcker den som läser frågorna.
    pub fn new(wake: Box<dyn Fn() + Send + Sync>) -> (Arc<Broker>, Receiver<Ask>) {
        let (tx, rx) = channel();
        let (books, jobs) = std::sync::mpsc::sync_channel::<Booking>(ACCOUNTING_QUEUE);
        // Bokföringen får aldrig hålla upp en session.
        std::thread::spawn(move || {
            for job in jobs {
                let _ = job
                    .servers
                    .iter()
                    .any(|s| crate::aaa::client::tacacs_account(&job.relay, s, &job.request, job.flags));
            }
        });
        let broker = Broker {
            view: Mutex::default(),
            asks: Mutex::new(tx),
            wake,
            sessions: Mutex::default(),
            lockout: Mutex::default(),
            started: Instant::now(),
            next: AtomicU64::new(1),
            devices: Mutex::default(),
            audit: Mutex::default(),
            books,
            locks: Mutex::default(),
        };
        (Arc::new(broker), rx)
    }

    /// Ritningen, det byggda och vägen till root just nu.
    pub fn set_view(&self, topo: &Topology, built: Option<&Topology>, exec: Option<&Executor>) {
        let mut v = lock(&self.view);
        if *v.topo != *topo {
            v.topo = Arc::new(topo.clone());
        }
        if v.built.as_deref() != built {
            v.built = built.map(|b| Arc::new(b.clone()));
        }
        v.exec = exec.cloned();
    }

    fn ask(&self, ask: Ask) {
        let _ = lock(&self.asks).send(ask);
        (self.wake)();
    }

    fn log(&self, device: NodeId, user: &str, peer: IpAddr, what: What) {
        self.ask(Ask::Log(Event {
            device,
            user: super::clean_name(user),
            peer: peer.to_string(),
            what,
            command: String::new(),
        }));
    }

    /// Loggen där kommandona hamnar (annars bara i minnet).
    pub fn set_audit(&self, log: Arc<Mutex<audit::Log>>) {
        *lock(&self.audit) = log;
    }

    pub fn audit(&self) -> Arc<Mutex<audit::Log>> {
        lock(&self.audit).clone()
    }

    fn device(&self, device: NodeId) -> Option<(DeviceCfg, Relay)> {
        let d = lock(&self.devices);
        let cfg = d.1.iter().find(|c| c.node == device)?.clone();
        let relay = Relay {
            path: super::aaa_socket_path(d.0, &cfg.name),
            uid: d.0,
        };
        Some((cfg, relay))
    }

    fn record(&self, device: &str, user: &str, peer: &str, command: &str, outcome: Outcome, detail: &str) {
        let record = Record {
            time: crate::flode::daemon::now_ms() / 1000,
            device: device.into(),
            user: super::clean_name(user),
            peer: peer.into(),
            command: command.into(),
            outcome,
            detail: tac::cut(detail, 200).into(),
        };
        lock(&self.audit()).add(record);
        (self.wake)();
    }

    /// Skickar en post till enhetens TACACS+-bokföring, om den har någon.
    fn book(&self, device: NodeId, commands: bool, user: &str, peer: &str, command: &str, flags: u8) {
        let Some((cfg, relay)) = self.device(device) else {
            return;
        };
        let group = if commands {
            &cfg.aaa.command_accounting
        } else {
            &cfg.aaa.exec_accounting
        };
        let Some(crate::aaa::Method::Servers(servers, false)) =
            cfg.aaa.method(group).filter(|_| cfg.aaa.new_model)
        else {
            return;
        };
        let mut args = vec!["service=shell".to_string()];
        let mut words = command.split_whitespace();
        if let Some(first) = words.next() {
            args.push(format!("cmd={first}"));
            args.extend(words.take(100).map(|w| format!("cmd-arg={w}")));
        }
        let _ = self.books.try_send(Booking {
            relay,
            servers: servers.into_iter().cloned().collect(),
            request: tac::Request {
                user: user.into(),
                port: "ssh".into(),
                remote: peer.into(),
                args,
            },
            flags,
        });
    }

    /// En förbindelse har loggat in eller ut.
    fn session_event(&self, device: NodeId, user: &str, peer: IpAddr, what: What) {
        self.log(device, user, peer, what);
        let (text, flags, outcome) = match what {
            What::Login => ("login", tac::ACCT_START, Outcome::Ok),
            What::Logout => ("logout", tac::ACCT_STOP, Outcome::Ok),
            _ => ("login", 0, Outcome::Denied),
        };
        if let Some((cfg, _)) = self.device(device) {
            self.record(&cfg.name, user, &peer.to_string(), text, outcome, "");
        }
        if flags != 0 {
            self.book(device, false, user, &peer.to_string(), "", flags);
        }
    }

    /// Antal öppna sessioner.
    pub fn session_count(&self) -> usize {
        lock(&self.sessions).len()
    }

    /// Ger sessionen en ledig linje, om det finns någon.
    fn open(&self, device: NodeId, login: Login, peer: &str) -> Option<u64> {
        let mut list = lock(&self.sessions);
        let line = (0..SESSIONS_MAX).find(|l| !list.iter().any(|s| s.device == device && s.line == *l))?;
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        list.push(Live {
            id,
            kill: Arc::default(),
            netconf: false,
            login,
            device,
            line,
            peer: peer.into(),
            used: Instant::now(),
        });
        Some(id)
    }

    fn close(&self, id: u64) {
        lock(&self.sessions).retain(|s| s.id != id);
        lock(&self.locks).retain(|_, holder| *holder != id);
    }

    /// Märker sessionen som NETCONF och ger det `kill-session` väcker.
    fn netconf_session(&self, id: u64) -> Arc<tokio::sync::Notify> {
        let mut list = lock(&self.sessions);
        match list.iter_mut().find(|s| s.id == id) {
            Some(s) => {
                s.netconf = true;
                s.kill.clone()
            }
            None => Arc::default(),
        }
    }

    /// Inloggning för en enda RESTCONF- eller gNMI-begäran. Blockerar medan
    /// AAA-servern svarar. Sessionen avslutas när svaret släpps.
    pub fn api_login(
        self: &Arc<Self>,
        node: NodeId,
        from: IpAddr,
        user: &str,
        password: &str,
    ) -> Result<ApiSession, ApiRefusal> {
        let (cfg, relay) = self.device(node).ok_or(ApiRefusal::Denied)?;
        if lock(&self.lockout).locked(node, from, Instant::now()) {
            self.log(node, user, from, What::Locked);
            return Err(ApiRefusal::Denied);
        }
        let remote = from.to_string();
        let granted = AaaAsk {
            aaa: &cfg.aaa,
            users: &cfg.users,
            relay: &relay,
            device: &cfg.name,
            remote: &remote,
        }
        .password(user, password);
        let Some(granted) = granted else {
            lock(&self.lockout).fail(node, from, Instant::now());
            self.session_event(node, user, from, What::Denied);
            return Err(ApiRefusal::Denied);
        };
        let login = Login {
            granted,
            enable_secret: cfg.enable_secret.clone(),
        };
        let privilege = login.granted.privilege;
        let name = login.name().to_string();
        let mut list = lock(&self.sessions);
        if list
            .iter()
            .filter(|s| s.device == node && s.line == usize::MAX)
            .count()
            >= API_SESSIONS_MAX
        {
            return Err(ApiRefusal::Busy);
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        list.push(Live {
            id,
            kill: Arc::default(),
            netconf: false,
            login,
            device: node,
            line: usize::MAX,
            peer: remote.clone(),
            used: Instant::now(),
        });
        drop(list);
        Ok(ApiSession {
            broker: self.clone(),
            by: By {
                session: id,
                block: 0,
                device: node,
                user: name,
                peer: remote,
                line: String::new(),
            },
            privilege,
        })
    }

    /// Är sessionen kvar? En ändring från en session som har kopplats ner görs
    /// aldrig, även om den redan låg i kön.
    pub fn alive(&self, id: u64) -> bool {
        lock(&self.sessions).iter().any(|s| s.id == id)
    }

    /// Glöm sessionerna vars enhet, användare eller lösenord inte finns kvar.
    fn prune(&self, devices: &[DeviceCfg]) {
        lock(&self.sessions).retain(|s| devices.iter().any(|d| d.node == s.device && s.login.holds(d)));
        let alive: Vec<u64> = lock(&self.sessions).iter().map(|s| s.id).collect();
        lock(&self.locks).retain(|_, holder| alive.contains(holder));
    }

    fn touch(&self, id: u64) {
        if let Some(s) = lock(&self.sessions).iter_mut().find(|s| s.id == id) {
            s.used = Instant::now();
        }
    }

    fn wait(rx: Receiver<Result<String, String>>) -> Result<String, String> {
        rx.recv_timeout(ASK_WAIT)
            .unwrap_or_else(|_| Err(tr("% Nätlabb svarade inte i tid.").into()))
    }
}

impl Host for Broker {
    fn authorize(&self, by: &By, command: &str) -> Result<(), String> {
        let session = lock(&self.sessions)
            .iter()
            .find(|s| s.id == by.session)
            .map(|s| (s.login.name().to_string(), s.login.granted.privilege));
        let Some((name, privilege)) = session else {
            return Err(tr(ENDED).into());
        };
        let Some((cfg, relay)) = self.device(by.device) else {
            return Err(tr(ENDED).into());
        };
        let ask = AaaAsk {
            aaa: &cfg.aaa,
            users: &cfg.users,
            relay: &relay,
            device: &cfg.name,
            remote: &by.peer,
        };
        if ask.command(&name, privilege, command) {
            Ok(())
        } else {
            Err(tr("% Behörighet nekad av AAA-servern.").into())
        }
    }

    fn audit_command(&self, by: &By, command: &str, outcome: Outcome, detail: &str) {
        let Some((cfg, _)) = self.device(by.device) else {
            return;
        };
        self.record(&cfg.name, &by.user, &by.peer, command, outcome, detail);
        self.ask(Ask::Log(Event {
            device: by.device,
            user: super::clean_name(&by.user),
            peer: by.peer.clone(),
            what: What::Command,
            command: format!("{command} ({})", outcome.label()),
        }));
        self.book(by.device, true, &by.user, &by.peer, command, tac::ACCT_STOP);
    }

    fn accounting(&self, by: &By) -> Vec<String> {
        let Some((cfg, _)) = self.device(by.device) else {
            return Vec::new();
        };
        lock(&self.audit()).recent(&cfg.name, 100)
    }

    fn startup(&self, by: &By) -> Result<String, String> {
        if !self.alive(by.session) {
            return Err(tr(ENDED).into());
        }
        let (reply, rx) = channel();
        self.ask(Ask::Startup {
            by: by.clone(),
            reply,
        });
        Broker::wait(rx)
    }

    fn view(&self) -> (Arc<Topology>, Option<Arc<Topology>>) {
        let v = lock(&self.view);
        (v.topo.clone(), v.built.clone())
    }

    fn read(&self, argv: &[String]) -> ios::Output {
        let exec = lock(&self.view).exec.clone();
        let Some(exec) = exec else {
            return Err(tr("Nätlabb är inte anslutet för root. Tryck på Anslut.").into());
        };
        let o = exec.run_blocking(argv.to_vec(), Duration::from_secs(30));
        if o.code == Some(0) {
            Ok(o.stdout)
        } else {
            Err(o.stdout + &o.stderr)
        }
    }

    fn apply(&self, by: &By, edits: Vec<Edit>, note: String) -> Result<String, String> {
        if !self.alive(by.session) {
            return Err(tr(ENDED).into());
        }
        let (reply, rx) = channel();
        self.ask(Ask::Apply {
            by: by.clone(),
            edits,
            note,
            reply,
        });
        Broker::wait(rx)
    }

    fn save(&self, by: &By) -> Result<String, String> {
        if !self.alive(by.session) {
            return Err(tr(ENDED).into());
        }
        let (reply, rx) = channel();
        self.ask(Ask::Save {
            by: by.clone(),
            reply,
        });
        Broker::wait(rx)
    }

    fn vty(&self, by: &By) -> ios::Vty {
        let list = lock(&self.sessions);
        let mut rows: Vec<ios::VtyRow> = list
            .iter()
            .filter(|s| s.device == by.device && s.line != usize::MAX)
            .map(|s| ios::VtyRow {
                line: s.line,
                user: s.login.name().to_string(),
                peer: s.peer.clone(),
                idle: if s.id == by.session {
                    0
                } else {
                    s.used.elapsed().as_secs()
                },
            })
            .collect();
        rows.sort_by_key(|r| r.line);
        ios::Vty {
            line: list.iter().find(|s| s.id == by.session).map_or(0, |s| s.line),
            sessions: rows,
            uptime: self.started.elapsed().as_secs(),
        }
    }

    fn enable_failed(&self, by: &By) -> bool {
        let from: IpAddr = by.peer.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let now = Instant::now();
        let locked = {
            let mut l = lock(&self.lockout);
            l.fail(by.device, from, now);
            l.locked(by.device, from, now)
        };
        self.log(by.device, &by.user, from, What::EnableDenied);
        locked
    }
}

/// En RESTCONF- eller gNMI-begäran som har loggat in.
pub struct ApiSession {
    broker: Arc<Broker>,
    pub by: By,
    pub privilege: u8,
}

impl Drop for ApiSession {
    fn drop(&mut self) {
        self.broker.close(self.by.session);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiRefusal {
    Denied,
    /// För många begäranden på en gång.
    Busy,
}

impl Datastore for Broker {
    fn lock_running(&self, by: &By) -> Result<(), u64> {
        let mut locks = lock(&self.locks);
        match locks.get(&by.device) {
            Some(holder) => Err(*holder),
            None => {
                locks.insert(by.device, by.session);
                Ok(())
            }
        }
    }

    fn unlock_running(&self, by: &By) -> bool {
        let mut locks = lock(&self.locks);
        let own = locks.get(&by.device) == Some(&by.session);
        if own {
            locks.remove(&by.device);
        }
        own
    }

    fn lock_holder(&self, device: NodeId) -> Option<u64> {
        lock(&self.locks).get(&device).copied()
    }

    fn kill_session(&self, by: &By, id: u64) -> bool {
        let kill = lock(&self.sessions)
            .iter()
            .find(|s| s.id == id && s.netconf && s.device == by.device)
            .map(|s| s.kill.clone());
        let Some(kill) = kill else {
            return false;
        };
        // Sessionen får inte göra något mer, och kanalen stängs.
        self.close(id);
        kill.notify_one();
        true
    }
}

/// En enhet att servera.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceCfg {
    pub node: NodeId,
    pub name: String,
    pub users: Vec<SshUser>,
    pub enable_secret: String,
    pub scp: bool,
    pub aaa: Aaa,
    /// Skalet och `exec` (`transport input ssh`).
    pub ssh: bool,
    pub netconf: bool,
    pub restconf: bool,
    pub gnmi: bool,
    /// Enhetens adresser, till TLS-certifikatet.
    pub addresses: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    /// Labbets nyckel, för värdnycklarna.
    pub lab: String,
    /// Uid som reläerna kör som.
    pub uid: u32,
    pub devices: Vec<DeviceCfg>,
}

/// Enheterna i det byggda nätet som har SSH på och som `ok` godkänner.
pub fn devices(built: &Topology, ok: impl Fn(&crate::model::Node) -> bool) -> Vec<DeviceCfg> {
    built
        .nodes
        .iter()
        .filter(|n| super::active(n) && built.is_here(n.id) && ok(n))
        .filter(|n| n.machine.is_none_or(|m| m == crate::machines::LOCAL))
        .map(|n| DeviceCfg {
            node: n.id,
            name: n.name.clone(),
            users: n.ssh.users.clone(),
            enable_secret: n.ssh.enable_secret.clone(),
            scp: n.ssh.scp,
            aaa: n.ssh.aaa.clone(),
            ssh: n.ssh.enabled,
            netconf: n.ssh.netconf,
            restconf: n.ssh.restconf,
            gnmi: n.ssh.gnmi,
            addresses: super::addresses(built, n.id),
        })
        .collect()
}

/// En enhets adresser för den egna datorn, och fel att visa.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Served {
    /// SSH och NETCONF på 127.0.0.1.
    pub ports: BTreeMap<NodeId, u16>,
    /// RESTCONF och gNMI på 127.0.0.1.
    pub rest_ports: BTreeMap<NodeId, u16>,
    pub gnmi_ports: BTreeMap<NodeId, u16>,
    pub errors: Vec<String>,
}

enum Command {
    Set(Config, Sender<Served>),
}

/// Servern. Släpps den stängs allt: uttagen tas bort och sessionerna bryts.
pub struct Server {
    tx: Option<mpsc::UnboundedSender<Command>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub fn start(broker: Arc<Broker>, state: PathBuf) -> std::io::Result<Server> {
        let (tx, rx) = mpsc::unbounded_channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let thread = std::thread::Builder::new()
            .name("ssh".into())
            .spawn(move || runtime.block_on(run(rx, broker, state)))?;
        Ok(Server {
            tx: Some(tx),
            thread: Some(thread),
        })
    }

    /// Byt vad som serveras. En borttagen enhet, och en användare som tagits
    /// bort eller bytt lösenord, kopplas ner.
    pub fn set(&self, config: Config) -> Served {
        let (reply, rx) = channel();
        if let Some(tx) = &self.tx
            && tx.send(Command::Set(config, reply)).is_ok()
        {
            return rx.recv_timeout(Duration::from_secs(10)).unwrap_or_default();
        }
        Served::default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Enhetens inställningar just nu; `None` när den inte serveras längre.
type Current = Option<Arc<DeviceCfg>>;

/// En serverad enhet.
struct Device {
    name: String,
    port: Option<u16>,
    rest: Option<u16>,
    gnmi: Option<u16>,
    /// (ssh eller netconf, restconf, gnmi): byts de byggs enheten om.
    kinds: (bool, bool, bool),
    sockets: Vec<PathBuf>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    cfg: watch::Sender<Current>,
}

impl Drop for Device {
    fn drop(&mut self) {
        self.cfg.send_replace(None);
        for t in &self.tasks {
            t.abort();
        }
        for socket in &self.sockets {
            let _ = std::fs::remove_file(socket);
        }
    }
}

/// Det alla förbindelser delar.
struct Shared {
    broker: Arc<Broker>,
    /// Alla öppna förbindelser, och de oinloggades adresser.
    open: Mutex<(usize, Vec<IpAddr>)>,
}

/// Det en enhets förbindelser delar.
struct Door {
    shared: Arc<Shared>,
    node: NodeId,
    key: Arc<russh::server::Config>,
    cfg: watch::Receiver<Current>,
}

fn ssh_config(key: PrivateKey) -> russh::server::Config {
    let mut c = russh::server::Config::default();
    c.server_id = russh::SshId::Standard("SSH-2.0-Natlabb".into());
    c.methods = MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..]);
    c.auth_rejection_time = REJECT_WAIT;
    c.auth_rejection_time_initial = Some(Duration::ZERO);
    c.max_auth_attempts = REJECTS_MAX;
    c.inactivity_timeout = Some(IDLE);
    c.max_channels = 1;
    c.channel_buffer_size = 16;
    c.window_size = 256 * 1024;
    c.keys = vec![key];
    c
}

/// Uttagets katalog: 0700, ägd av `uid` (reläets användare) och inte en länk.
pub(super) fn socket_dir(uid: u32) -> Result<(), String> {
    let dir = super::socket_dir(uid);
    let made = std::fs::DirBuilder::new().mode(0o700).create(&dir);
    // SAFETY: geteuid har inga förutsättningar.
    let me = unsafe { libc::geteuid() };
    if made.is_ok() && me == 0 {
        std::os::unix::fs::chown(&dir, Some(uid), None).map_err(|e| e.to_string())?;
    }
    let meta = std::fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(trf(format!(
            "{dir} finns redan och är inte en egen katalog med 0700. Ta bort den."
        )));
    }
    Ok(())
}

pub(crate) fn unix_listener(uid: u32, path: &str) -> Result<UnixListener, String> {
    socket_dir(uid)?;
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(trf(format!("{path} används redan av ett annat Nätlabb.")));
    }
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).map_err(|e| format!("{path}: {e}"))?;
    let ok = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).and_then(|()| {
        // SAFETY: geteuid har inga förutsättningar.
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(path, Some(uid), None)
        } else {
            Ok(())
        }
    });
    ok.and_then(|()| l.set_nonblocking(true))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(l)
}

fn kinds(c: &DeviceCfg) -> (bool, bool, bool) {
    (c.ssh || c.netconf, c.restconf, c.gnmi)
}

/// En port på 127.0.0.1: den förra om den är ledig, annars den första lediga
/// från `first`.
fn local_listener(preferred: Option<u16>, first: u16) -> Result<(tokio::net::TcpListener, u16), String> {
    let none = || tr("Ingen ledig port på 127.0.0.1.").to_string();
    let tcp = preferred
        .into_iter()
        .chain(first..first.saturating_add(200))
        .find_map(|p| TcpListener::bind((Ipv4Addr::LOCALHOST, p)).ok())
        .ok_or_else(none)?;
    tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
    let port = tcp.local_addr().map_err(|e| e.to_string())?.port();
    let tcp = tokio::net::TcpListener::from_std(tcp).map_err(|e| e.to_string())?;
    Ok((tcp, port))
}

/// Vad som görs med en mottagen förbindelse.
type Accept = Arc<dyn Fn(Incoming, IpAddr) + Send + Sync>;

pub(crate) enum Incoming {
    Relay(BufReader<tokio::net::UnixStream>),
    Local(tokio::net::TcpStream),
}

/// Lyssnar på enhetens uttag (från reläet) och på 127.0.0.1.
fn listen(
    uid: u32,
    path: &str,
    local: tokio::net::TcpListener,
    accept: Accept,
) -> Result<[tokio::task::JoinHandle<()>; 2], String> {
    let unix = unix_listener(uid, path)?;
    let unix = tokio::net::UnixListener::from_std(unix).map_err(|e| e.to_string())?;
    let a = accept.clone();
    let from_relay = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = unix.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            // Bara reläet (eller root, eller användaren själv).
            // SAFETY: geteuid har inga förutsättningar.
            let me = unsafe { libc::geteuid() };
            if !stream.peer_cred().is_ok_and(|c| [uid, me, 0].contains(&c.uid())) {
                continue;
            }
            let accept = a.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                let mut first = (&mut stream).take(64);
                let read = first.read_line(&mut line);
                if tokio::time::timeout(Duration::from_secs(5), read).await.is_ok()
                    && let Ok(from) = line.trim().parse::<IpAddr>()
                {
                    accept(Incoming::Relay(stream), from);
                }
            });
        }
    });
    let from_host = tokio::spawn(async move {
        loop {
            let Ok((stream, from)) = local.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            accept(Incoming::Local(stream), from.ip());
        }
    });
    Ok([from_relay, from_host])
}

/// Förra portarna för enheten, om den serveras igen.
type Ports = (Option<u16>, Option<u16>, Option<u16>);

fn serve(
    shared: &Arc<Shared>,
    config: &Config,
    cfg: DeviceCfg,
    state: &std::path::Path,
    previous: Ports,
    index: u16,
) -> Result<Device, String> {
    let (current, watched) = watch::channel(Some(Arc::new(cfg.clone())));
    let mut device = Device {
        name: cfg.name.clone(),
        port: None,
        rest: None,
        gnmi: None,
        kinds: kinds(&cfg),
        sockets: Vec::new(),
        tasks: Vec::new(),
        cfg: current,
    };
    let uid = config.uid;
    let open_on = |device: &mut Device, socket: String, preferred, first, accept| -> Result<u16, String> {
        let (tcp, port) = local_listener(preferred, first)?;
        device.tasks.extend(listen(uid, &socket, tcp, accept)?);
        device.sockets.push(socket.into());
        Ok(port)
    };
    if device.kinds.0 {
        let key = super::keys::host_key(state, &config.lab, cfg.node)
            .map_err(|e| format!("{}: {e:#}", cfg.name))?;
        let door = Arc::new(Door {
            shared: shared.clone(),
            node: cfg.node,
            key: Arc::new(ssh_config(key)),
            cfg: watched.clone(),
        });
        let accept: Accept = Arc::new(move |stream, from| {
            let door = door.clone();
            match stream {
                Incoming::Relay(s) => drop(tokio::spawn(connection(door, s, from))),
                Incoming::Local(s) => drop(tokio::spawn(connection(door, s, from))),
            }
        });
        let socket = super::port_path(uid, &cfg.name, 22);
        device.port = Some(open_on(
            &mut device,
            socket,
            previous.0,
            super::FIRST_PORT,
            accept,
        )?);
    }
    if cfg.restconf || cfg.gnmi {
        let tls = crate::prognat::tls::server_config(state, &config.lab, &cfg)?;
        for (on, port, first, previous) in [
            (
                cfg.restconf,
                super::RESTCONF_PORT,
                super::FIRST_REST_PORT,
                previous.1,
            ),
            (cfg.gnmi, super::GNMI_PORT, super::FIRST_GNMI_PORT, previous.2),
        ] {
            if !on {
                continue;
            }
            let service = crate::prognat::serve::Service::new(
                shared.broker.clone(),
                cfg.node,
                watched.clone(),
                tls.clone(),
                port == super::GNMI_PORT,
            );
            let accept: Accept = Arc::new(move |stream, from| service.accept(stream, from));
            let socket = super::port_path(uid, &cfg.name, port);
            // Samma port varje gång, så att exporterade filer stämmer.
            let got = open_on(
                &mut device,
                socket,
                previous.or(Some(first.saturating_add(index))),
                first,
                accept,
            )?;
            if port == super::GNMI_PORT {
                device.gnmi = Some(got);
            } else {
                device.rest = Some(got);
            }
        }
    }
    Ok(device)
}

async fn run(mut rx: mpsc::UnboundedReceiver<Command>, broker: Arc<Broker>, state: PathBuf) {
    let shared = Arc::new(Shared {
        broker,
        open: Mutex::default(),
    });
    let mut served: BTreeMap<NodeId, Device> = BTreeMap::new();
    let mut ports: BTreeMap<NodeId, Ports> = BTreeMap::new();
    let mut lab = String::new();
    let mut uid = 0;
    while let Some(Command::Set(config, reply)) = rx.recv().await {
        if config.lab != lab {
            ports.clear();
        }
        if config.lab != lab || config.uid != uid {
            served.clear();
            lab = config.lab.clone();
            uid = config.uid;
        }
        // Det som tagits bort eller bytt namn stängs först.
        served.retain(|id, d| {
            config
                .devices
                .iter()
                .any(|c| c.node == *id && c.name == d.name && kinds(c) == d.kinds)
        });
        // Uppgiften som avbröts har kvar sin port tills den har körts.
        tokio::task::yield_now().await;
        let mut errors = Vec::new();
        *lock(&shared.broker.devices) = (config.uid, config.devices.clone());
        for (index, cfg) in config.devices.iter().enumerate() {
            if let Some(d) = served.get(&cfg.node) {
                d.cfg.send_if_modified(|c| {
                    let changed = c.as_deref() != Some(cfg);
                    if changed {
                        *c = Some(Arc::new(cfg.clone()));
                    }
                    changed
                });
                continue;
            }
            let id = cfg.node;
            // Platsen bland enheterna med samma protokoll.
            let before = &config.devices[..index];
            let index = before.iter().filter(|c| c.restconf || c.gnmi).count();
            let previous = ports.get(&id).copied().unwrap_or_default();
            match serve(&shared, &config, cfg.clone(), &state, previous, index as u16) {
                Ok(d) => {
                    ports.insert(id, (d.port, d.rest, d.gnmi));
                    served.insert(id, d);
                }
                Err(e) => errors.push(e),
            }
        }
        // Innan svaret: den som frågar vet sedan att återkallade sessioner är slut.
        shared.broker.prune(&config.devices);
        let pick =
            |f: fn(&Device) -> Option<u16>| served.iter().filter_map(|(id, d)| Some((*id, f(d)?))).collect();
        let _ = reply.send(Served {
            ports: pick(|d| d.port),
            rest_ports: pick(|d| d.rest),
            gnmi_ports: pick(|d| d.gnmi),
            errors,
        });
    }
    served.clear();
    // Låt sessionerna säga adjö.
    let end = Instant::now() + Duration::from_secs(2);
    while lock(&shared.open).0 > 0 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// En förbindelse, från första byte till sista.
async fn connection<S>(door: Arc<Door>, stream: S, from: IpAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    {
        let mut open = lock(&door.shared.open);
        let extra = if from.is_loopback() { LOCAL_EXTRA } else { 0 };
        if open.0 >= CONNECTIONS_MAX + extra
            || open.1.iter().filter(|a| **a == from).count() >= PENDING_PER_ADDRESS
        {
            return;
        }
        open.0 += 1;
        open.1.push(from);
    }
    let authed: Arc<Mutex<Option<Login>>> = Arc::default();
    let handler = Connection {
        door: door.clone(),
        from,
        session: None,
        privilege: 1,
        user: String::new(),
        password_fails: 0,
        key_rejected: None,
        channel: None,
        rows: 0,
        authed: authed.clone(),
        enable_secret: String::new(),
    };
    let pending = |shared: &Shared| {
        let mut open = lock(&shared.open);
        if let Some(i) = open.1.iter().position(|a| *a == from) {
            open.1.swap_remove(i);
        }
    };
    let mut cfg = door.cfg.clone();
    let login_of = authed.clone();
    let key = door.key.clone();
    let shared = door.shared.clone();
    let talk = async {
        let login = tokio::time::sleep(Duration::from_secs(LOGIN_SECS));
        tokio::pin!(login);
        let started = tokio::select! {
            s = russh::server::start_stream(key, stream, handler) => s.ok(),
            () = &mut login => None,
        };
        let Some((_handle, run)) = started else { return };
        tokio::pin!(run);
        tokio::select! {
            _ = &mut run => return,
            () = &mut login => {}
        }
        // Inloggad i tid: vänta ut förbindelsen.
        if lock(&authed).is_some() {
            let _ = run.await;
        }
    };
    tokio::select! {
        () = talk => {}
        () = async {
            loop {
                let gone = {
                    let now = cfg.borrow_and_update();
                    match (&*now, &*lock(&login_of)) {
                        (None, _) => true,
                        (Some(c), Some(login)) => !login.holds(c),
                        (Some(_), None) => false,
                    }
                };
                if gone || cfg.changed().await.is_err() {
                    break;
                }
            }
        } => {}
    }
    // Efter en lyckad inloggning är adressen redan borttagen.
    if lock(&login_of).is_none() {
        pending(&shared);
    }
    lock(&shared.open).0 -= 1;
}

struct Connection {
    door: Arc<Door>,
    from: IpAddr,
    /// Sessionens nummer, när inloggningen har lyckats.
    session: Option<u64>,
    privilege: u8,
    user: String,
    password_fails: usize,
    /// Namnet med en nyckel som inte godtogs. Räknas som ett fel först om
    /// förbindelsen aldrig loggar in: en klient provar ofta flera nycklar.
    key_rejected: Option<String>,
    channel: Option<Channel<Msg>>,
    rows: u32,
    authed: Arc<Mutex<Option<Login>>>,
    enable_secret: String,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(id) = self.session.take() {
            let broker = &self.door.shared.broker;
            broker.close(id);
            broker.session_event(self.door.node, &self.user, self.from, What::Logout);
        } else if let Some(user) = self.key_rejected.take()
            && self.password_fails == 0
        {
            let broker = &self.door.shared.broker;
            lock(&broker.lockout).fail(self.door.node, self.from, Instant::now());
            broker.session_event(self.door.node, &user, self.from, What::Denied);
        }
    }
}

/// Vad en kanal används till.
enum Job {
    Shell,
    Exec(String),
    /// `scp -f` eller `-t` (klienten skickar).
    Scp(bool, scp::Name),
    Sftp,
    Netconf,
    /// Ett fel att skriva ut och avsluta med.
    Refuse(String),
}

/// Det tråden bakom en kanal gör: läser klientens byte, skriver svaren och ger
/// utgångsstatus.
type Work = Box<dyn FnOnce(&mut dyn FnMut() -> Option<Vec<u8>>, &mut dyn FnMut(Vec<u8>)) -> u32 + Send>;

impl Connection {
    /// Startar skalet, kommandot eller filöverföringen på kanalen.
    fn run(&mut self, job: Job) -> bool {
        let (Some(channel), Some(session)) = (self.channel.take(), self.session) else {
            return false;
        };
        let by = By {
            session,
            block: 0,
            device: self.door.node,
            user: self.user.clone(),
            peer: self.from.to_string(),
            line: String::new(),
        };
        let broker = self.door.shared.broker.clone();
        let (privilege, enable_secret) = (self.privilege, self.enable_secret.clone());
        let mut cli = Cli::new(broker.clone(), by.clone(), privilege, enable_secret.clone());
        cli.set_rows(self.rows);
        let alive = broker.clone();
        let forward = matches!(job, Job::Shell | Job::Scp(..) | Job::Sftp | Job::Netconf);
        let kill = match job {
            Job::Netconf => broker.netconf_session(session),
            _ => Arc::default(),
        };
        let files = CliFiles {
            broker: broker.clone(),
            by,
            privilege,
            enable_secret,
        };
        let work: Work = match job {
            Job::Shell => Box::new(move |input, out| {
                cli.start(out);
                while let Some(data) = input() {
                    if !cli.feed(&data, out) {
                        break;
                    }
                }
                u32::from(cli.failed())
            }),
            Job::Exec(command) => Box::new(move |_, out| {
                for line in command.lines().take(100) {
                    // Resten av raderna körs inte när sessionen har brutits.
                    if !alive.alive(session) {
                        break;
                    }
                    let (text, close) = cli.exec(line);
                    out(text.into_bytes());
                    if close {
                        break;
                    }
                }
                u32::from(cli.failed())
            }),
            Job::Scp(sink, name) => Box::new(move |input, out| {
                let mut files = files;
                let mut stream = scp::Stream {
                    input,
                    output: out,
                    buffer: Vec::new(),
                };
                if sink {
                    scp::sink(&mut stream, &mut files, name)
                } else {
                    scp::source(&mut stream, &mut files, name)
                }
            }),
            Job::Sftp => Box::new(move |input, out| {
                let mut files = files;
                let mut sftp = scp::Sftp::default();
                while let Some(data) = input() {
                    if !alive.alive(session) || !sftp.feed(&data, &mut files, out) {
                        return 1;
                    }
                }
                0
            }),
            Job::Netconf => {
                let client = (broker.clone(), files.by, privilege);
                Box::new(move |input, out| {
                    let (broker, by, privilege) = client;
                    let mut netconf = netconf::Session::new(Client {
                        host: broker.as_ref(),
                        by,
                        privilege,
                        protocol: "netconf",
                    });
                    out(netconf.greeting());
                    while let Some(data) = input() {
                        if !broker.alive(session) || !netconf.feed(&data, out) {
                            break;
                        }
                    }
                    0
                })
            }
            Job::Refuse(message) => Box::new(move |_, out| {
                out(format!("\u{1}{message}\n").into_bytes());
                1
            }),
        };
        tokio::spawn(pipe(channel, work, forward, broker, session, kill));
        true
    }
}

/// Kopplar kanalen till [`Work`]. Arbetet görs i en egen tråd, eftersom
/// avläsningar och ändringar får ta tid.
async fn pipe(
    channel: Channel<Msg>,
    work: Work,
    forward: bool,
    broker: Arc<Broker>,
    session: u64,
    kill: Arc<tokio::sync::Notify>,
) {
    let (mut read, write) = channel.split();
    let (input, mut lines) = mpsc::channel::<Vec<u8>>(8);
    let (output, mut printed) = mpsc::channel::<Vec<u8>>(8);
    // Skrivs innan utskriften stängs, så att utgångsstatusen alltid är känd då.
    let status = Arc::new(AtomicU64::new(0));
    let result = status.clone();
    std::thread::spawn(move || {
        let mut out = |b: Vec<u8>| {
            let _ = output.blocking_send(b);
        };
        let code = work(&mut || lines.blocking_recv(), &mut out);
        result.store(u64::from(code), Ordering::SeqCst);
    });
    let mut writer = write.make_writer();
    let send = async {
        while let Some(b) = printed.recv().await {
            let done = tokio::time::timeout(OUTPUT_WAIT, async {
                writer.write_all(&b).await?;
                writer.flush().await
            })
            .await;
            if !matches!(done, Ok(Ok(()))) {
                break;
            }
        }
    };
    let receive = async {
        let input = input;
        loop {
            let msg = tokio::select! {
                msg = read.wait() => msg,
                () = kill.notified() => None,
            };
            let Some(msg) = msg else { break };
            match msg {
                ChannelMsg::Data { data } if forward => {
                    broker.touch(session);
                    if input.send(data.to_vec()).await.is_err() {
                        break;
                    }
                }
                ChannelMsg::Close => break,
                ChannelMsg::Eof if forward => break,
                _ => {}
            }
        }
        // Tråden får veta att det är slut.
        drop(input);
        // Låt utskriften gå klart innan allt stängs.
        std::future::pending::<()>().await;
    };
    let closed = async {
        tokio::pin!(receive);
        tokio::select! {
            () = send => {}
            () = &mut receive => {}
        }
    };
    closed.await;
    let _ = write.exit_status(status.load(Ordering::SeqCst) as u32).await;
    let _ = write.eof().await;
    let _ = write.close().await;
}

/// De virtuella filerna, genom kommandoraden.
struct CliFiles {
    broker: Arc<Broker>,
    by: By,
    privilege: u8,
    enable_secret: String,
}

impl CliFiles {
    fn cli(&self) -> Cli {
        Cli::new(
            self.broker.clone(),
            self.by.clone(),
            self.privilege,
            self.enable_secret.clone(),
        )
    }

    fn note(&self, command: &str, outcome: Outcome, detail: &str) {
        self.broker.audit_command(&self.by, command, outcome, detail);
    }
}

/// Flest rader i en fil som slås ihop, och fel som räknas upp.
const MERGE_LINES: usize = 5000;

impl scp::Files for CliFiles {
    fn read(&mut self, name: scp::Name) -> Result<Vec<u8>, String> {
        match name {
            scp::Name::Running => {
                // Samma text, behörighet och logg som kommandot.
                let (text, failed) = self.cli().line("show running-config");
                if failed {
                    return Err(text);
                }
                Ok(text.replace("\r\n", "\n").into_bytes())
            }
            scp::Name::Startup => {
                let command = "show startup-config";
                if let Err(e) = self.broker.authorize(&self.by, command) {
                    self.note(command, Outcome::Denied, &e);
                    return Err(e);
                }
                let text = self.broker.startup(&self.by);
                self.note(
                    command,
                    if text.is_ok() {
                        Outcome::Ok
                    } else {
                        Outcome::Failed
                    },
                    "",
                );
                text.map(|t| (t + "\n").into_bytes())
            }
        }
    }

    fn write(&mut self, _: scp::Name, data: &[u8]) -> Result<(), String> {
        let text = std::str::from_utf8(data).map_err(|_| tr("% Filen är inte text.").to_string())?;
        if text.lines().count() > MERGE_LINES {
            return Err(tr("% Filen har för många rader.").into());
        }
        let mut cli = self.cli();
        let (said, failed) = cli.line("configure terminal");
        if failed {
            return Err(said);
        }
        let (mut hidden, mut errors) = (0, Vec::new());
        for (number, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.trim() == "end" && !cli.in_key_string() {
                break;
            }
            // Det som maskerades när filen hämtades lämnas som det är.
            if line.contains(crate::assistant::mask::HIDDEN) {
                hidden += 1;
                continue;
            }
            if !self.broker.alive(self.by.session) {
                return Err(tr(ENDED).into());
            }
            let (said, failed) = cli.line(line);
            if failed && errors.len() < 5 {
                errors.push(format!("{}: {}", number + 1, said.replace("\r\n", " ").trim()));
            }
        }
        cli.line("end");
        let detail = trf(format!("{hidden} rader med dolda hemligheter hoppades över"));
        if errors.is_empty() {
            self.note("copy scp running-config", Outcome::Ok, &detail);
            Ok(())
        } else {
            let message = trf(format!("% Några rader gick inte: {}", errors.join("; ")));
            self.note("copy scp running-config", Outcome::Failed, "");
            Err(message)
        }
    }
}

/// RSA med SHA-1 godtas inte.
fn weak_signature(a: &Algorithm) -> bool {
    matches!(a, Algorithm::Rsa { hash: None } | Algorithm::Dsa)
}

/// Den lokala användaren med det namnet och den nyckeln.
fn key_user<'a>(users: &'a [SshUser], name: &str, key: &PublicKey) -> Option<&'a SshUser> {
    users
        .iter()
        .filter(|u| u.name == name)
        .find(|u| u.keys.iter().any(|k| super::pubkey::same(k, key)))
}

impl Connection {
    /// `transport input ssh`: en enhet med bara NETCONF har inget skal.
    fn shell_allowed(&self) -> bool {
        self.door.cfg.borrow().as_deref().is_some_and(|c| c.ssh)
    }

    /// `ip scp server enable` och nivå 15.
    fn scp_allowed(&self) -> bool {
        self.shell_allowed()
            && self.privilege >= 15
            && self.door.cfg.borrow().as_deref().is_some_and(|c| c.scp)
    }

    /// Prövar inloggningen. Frågor till en server får ta tid utan att hålla
    /// upp de andra sessionerna.
    async fn ask_aaa(
        &self,
        cfg: Arc<DeviceCfg>,
        f: impl FnOnce(&AaaAsk<'_>) -> Option<Granted> + Send + 'static,
    ) -> Option<Granted> {
        let (_, relay) = self.door.shared.broker.device(self.door.node)?;
        let remote = self.from.to_string();
        let ask = move || {
            f(&AaaAsk {
                aaa: &cfg.aaa,
                users: &cfg.users,
                relay: &relay,
                device: &cfg.name,
                remote: &remote,
            })
        };
        tokio::task::spawn_blocking(ask).await.ok().flatten()
    }

    fn logged_in(&mut self, asked_with: &DeviceCfg, granted: Granted) -> Auth {
        let broker = self.door.shared.broker.clone();
        let node = self.door.node;
        let login = Login {
            granted,
            enable_secret: asked_with.enable_secret.clone(),
        };
        // Inställningarna kan ha ändrats medan servern svarade.
        if !self.door.cfg.borrow().as_deref().is_some_and(|c| login.holds(c)) {
            return Auth::reject();
        }
        let Some(id) = broker.open(node, login.clone(), &self.from.to_string()) else {
            return Auth::reject();
        };
        self.session = Some(id);
        self.privilege = login.granted.privilege;
        self.user = login.name().to_string();
        self.enable_secret = login.enable_secret.clone();
        *lock(&self.authed) = Some(login);
        let mut open = lock(&self.door.shared.open);
        if let Some(i) = open.1.iter().position(|a| *a == self.from) {
            open.1.swap_remove(i);
        }
        drop(open);
        broker.session_event(node, &self.user, self.from, What::Login);
        Auth::Accept
    }
}

impl Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let Some(cfg) = self.door.cfg.borrow().clone() else {
            return Ok(Auth::reject());
        };
        let broker = &self.door.shared.broker;
        if lock(&broker.lockout).locked(self.door.node, self.from, Instant::now()) {
            return Ok(Auth::reject());
        }
        if !weak_signature(offer.algorithm) && key_user(&cfg.users, user, offer.public_key).is_some() {
            return Ok(Auth::Accept);
        }
        self.key_rejected = Some(user.to_string());
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let broker = self.door.shared.broker.clone();
        let (node, now) = (self.door.node, Instant::now());
        let Some(cfg) = self.door.cfg.borrow().clone() else {
            return Ok(Auth::reject());
        };
        if lock(&broker.lockout).locked(node, self.from, now) {
            broker.log(node, user, self.from, What::Locked);
            return Ok(Auth::reject());
        }
        // Allt prövas igen: det första svaret var bara en förfrågan.
        let found = key_user(&cfg.users, user, key.public_key).filter(|_| !weak_signature(key.algorithm));
        let Some(found) = found.cloned() else {
            self.key_rejected = Some(user.to_string());
            return Ok(Auth::reject());
        };
        let granted = self.ask_aaa(cfg.clone(), move |ask| ask.key(&found)).await;
        let Some(granted) = granted else {
            self.key_rejected = Some(user.to_string());
            return Ok(Auth::reject());
        };
        Ok(self.logged_in(&cfg, granted))
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let broker = self.door.shared.broker.clone();
        let (node, now) = (self.door.node, Instant::now());
        let Some(cfg) = self.door.cfg.borrow().clone() else {
            return Ok(Auth::reject());
        };
        if lock(&broker.lockout).locked(node, self.from, now) {
            broker.log(node, user, self.from, What::Locked);
            return Ok(Auth::reject());
        }
        if self.password_fails >= AUTH_TRIES {
            return Ok(Auth::reject());
        }
        let (name, secret) = (user.to_string(), password.to_string());
        let granted = self
            .ask_aaa(cfg.clone(), move |ask| ask.password(&name, &secret))
            .await;
        let Some(granted) = granted else {
            self.password_fails += 1;
            lock(&broker.lockout).fail(node, self.from, Instant::now());
            broker.session_event(node, user, self.from, What::Denied);
            return Ok(Auth::reject());
        };
        Ok(self.logged_in(&cfg, granted))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut SshSession,
    ) -> Result<(), Self::Error> {
        // En kanal per förbindelse. Släpps svaret nekas den.
        if self.session.is_some() && self.channel.is_none() {
            self.channel = Some(channel);
            reply.accept().await;
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        self.rows = rows;
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        if self.shell_allowed() && self.run(Job::Shell) {
            session.channel_success(channel)
        } else {
            session.channel_failure(channel)
        }
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(&data[..data.len().min(4096)]).into_owned();
        if !self.shell_allowed() {
            return session.channel_failure(channel);
        }
        let job = match scp::command(&command) {
            None => Job::Exec(command),
            Some(_) if !self.scp_allowed() => {
                Job::Refuse("scp: nekad (ip scp server enable och nivå 15)".into())
            }
            Some(Ok((sink, name))) => Job::Scp(sink, name),
            Some(Err(e)) => Job::Refuse(e),
        };
        if self.run(job) {
            session.channel_success(channel)
        } else {
            session.channel_failure(channel)
        }
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: &str,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        let netconf = self.door.cfg.borrow().as_deref().is_some_and(|c| c.netconf);
        let job = match name {
            "netconf" if netconf => Some(Job::Netconf),
            "sftp" if self.scp_allowed() => Some(Job::Sftp),
            _ => None,
        };
        if job.is_some_and(|j| self.run(j)) {
            session.channel_success(channel)
        } else {
            session.channel_failure(channel)
        }
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }
}

/// Skriver en rad till loggen på stderr (utan fönster).
pub fn print_event(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}
