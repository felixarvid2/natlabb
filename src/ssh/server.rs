//! SSH-servern: protokoll, inloggning och gränser. Körs i Nätlabbs vanliga
//! process, i en egen tråd. Bara lösenord, bara en `session`-kanal med skal
//! eller `exec` och pty: ingen vidarebefordran, ingen agent, X11, sftp eller
//! miljö.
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

use russh::keys::ssh_key::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session as SshSession};
use russh::{Channel, ChannelId, ChannelMsg, MethodKind, MethodSet, Pty};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch};

use super::cli::{By, Cli, Host};
use crate::control::Edit;
use crate::exec::Executor;
use crate::i18n::{tr, trf};
use crate::ios;
use crate::model::{NodeId, SshUser, Topology};

/// Så länge får inloggningen ta.
pub const LOGIN_SECS: u64 = 30;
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
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub device: NodeId,
    /// Redan rensat: det klienten skrev är opålitligt.
    pub user: String,
    pub peer: String,
    pub what: What,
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
        };
        format!("{what}: user {} from {} on {device}", self.user, self.peer)
            .chars()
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
    user: SshUser,
    enable_secret: String,
}

impl Login {
    /// Gäller inloggningen fortfarande? `enable secret` spelar bara roll för
    /// den som behöver det för att få `#`.
    fn holds(&self, cfg: &DeviceCfg) -> bool {
        cfg.users.contains(&self.user)
            && (self.user.privilege >= 15 || self.enable_secret == cfg.enable_secret)
    }
}

struct Live {
    id: u64,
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
}

impl Broker {
    /// `wake` väcker den som läser frågorna.
    pub fn new(wake: Box<dyn Fn() + Send + Sync>) -> (Arc<Broker>, Receiver<Ask>) {
        let (tx, rx) = channel();
        let broker = Broker {
            view: Mutex::default(),
            asks: Mutex::new(tx),
            wake,
            sessions: Mutex::default(),
            lockout: Mutex::default(),
            started: Instant::now(),
            next: AtomicU64::new(1),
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
        }));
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
    }

    /// Är sessionen kvar? En ändring från en session som har kopplats ner görs
    /// aldrig, även om den redan låg i kön.
    pub fn alive(&self, id: u64) -> bool {
        lock(&self.sessions).iter().any(|s| s.id == id)
    }

    /// Glöm sessionerna vars enhet, användare eller lösenord inte finns kvar.
    fn prune(&self, devices: &[DeviceCfg]) {
        lock(&self.sessions).retain(|s| devices.iter().any(|d| d.node == s.device && s.login.holds(d)));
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
            .filter(|s| s.device == by.device)
            .map(|s| ios::VtyRow {
                line: s.line,
                user: s.login.user.name.clone(),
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

/// En enhet att servera.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceCfg {
    pub node: NodeId,
    pub name: String,
    pub users: Vec<SshUser>,
    pub enable_secret: String,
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
        })
        .collect()
}

/// En enhets adresser för den egna datorn, och fel att visa.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Served {
    pub ports: BTreeMap<NodeId, u16>,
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
    port: u16,
    socket: PathBuf,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    cfg: watch::Sender<Current>,
}

impl Drop for Device {
    fn drop(&mut self) {
        self.cfg.send_replace(None);
        for t in &self.tasks {
            t.abort();
        }
        let _ = std::fs::remove_file(&self.socket);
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
    c.methods = MethodSet::from(&[MethodKind::Password][..]);
    c.auth_rejection_time = REJECT_WAIT;
    c.auth_rejection_time_initial = Some(Duration::ZERO);
    c.max_auth_attempts = AUTH_TRIES;
    c.inactivity_timeout = Some(IDLE);
    c.max_channels = 1;
    c.channel_buffer_size = 16;
    c.window_size = 256 * 1024;
    c.keys = vec![key];
    c
}

/// Uttagets katalog: 0700, ägd av `uid` (reläets användare) och inte en länk.
fn socket_dir(uid: u32) -> Result<(), String> {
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

fn unix_listener(uid: u32, path: &str) -> Result<UnixListener, String> {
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

/// En port på 127.0.0.1: den förra om den är ledig, annars den första lediga.
fn local_listener(preferred: Option<u16>) -> Option<TcpListener> {
    preferred
        .into_iter()
        .chain(super::FIRST_PORT..super::FIRST_PORT + 200)
        .find_map(|p| TcpListener::bind((Ipv4Addr::LOCALHOST, p)).ok())
        .filter(|l| l.set_nonblocking(true).is_ok())
}

fn serve(
    shared: &Arc<Shared>,
    config: &Config,
    cfg: DeviceCfg,
    state: &std::path::Path,
    port: Option<u16>,
) -> Result<Device, String> {
    let key =
        super::keys::host_key(state, &config.lab, cfg.node).map_err(|e| format!("{}: {e:#}", cfg.name))?;
    let path = super::socket_path(config.uid, &cfg.name);
    let unix = unix_listener(config.uid, &path)?;
    let tcp = local_listener(port).ok_or_else(|| tr("Ingen ledig port på 127.0.0.1.").to_string())?;
    let port = tcp.local_addr().map_err(|e| e.to_string())?.port();
    let (current, watched) = watch::channel(Some(Arc::new(cfg.clone())));
    let door = Arc::new(Door {
        shared: shared.clone(),
        node: cfg.node,
        key: Arc::new(ssh_config(key)),
        cfg: watched,
    });
    let unix = tokio::net::UnixListener::from_std(unix).map_err(|e| e.to_string())?;
    let tcp = tokio::net::TcpListener::from_std(tcp).map_err(|e| e.to_string())?;
    let uid = config.uid;
    let d = door.clone();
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
            let door = d.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                let mut first = (&mut stream).take(64);
                let read = first.read_line(&mut line);
                if tokio::time::timeout(Duration::from_secs(5), read).await.is_ok()
                    && let Ok(from) = line.trim().parse::<IpAddr>()
                {
                    connection(door, stream, from).await;
                }
            });
        }
    });
    let local = tokio::spawn(async move {
        loop {
            let Ok((stream, from)) = tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            tokio::spawn(connection(door.clone(), stream, from.ip()));
        }
    });
    Ok(Device {
        name: cfg.name,
        port,
        socket: path.into(),
        tasks: vec![from_relay, local],
        cfg: current,
    })
}

async fn run(mut rx: mpsc::UnboundedReceiver<Command>, broker: Arc<Broker>, state: PathBuf) {
    let shared = Arc::new(Shared {
        broker,
        open: Mutex::default(),
    });
    let mut served: BTreeMap<NodeId, Device> = BTreeMap::new();
    let mut ports: BTreeMap<NodeId, u16> = BTreeMap::new();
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
        served.retain(|id, d| config.devices.iter().any(|c| c.node == *id && c.name == d.name));
        // Uppgiften som avbröts har kvar sin port tills den har körts.
        tokio::task::yield_now().await;
        let mut errors = Vec::new();
        for cfg in &config.devices {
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
            match serve(&shared, &config, cfg.clone(), &state, ports.get(&id).copied()) {
                Ok(d) => {
                    ports.insert(id, d.port);
                    served.insert(id, d);
                }
                Err(e) => errors.push(e),
            }
        }
        // Innan svaret: den som frågar vet sedan att återkallade sessioner är slut.
        shared.broker.prune(&config.devices);
        let _ = reply.send(Served {
            ports: served.iter().map(|(id, d)| (*id, d.port)).collect(),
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
            broker.log(self.door.node, &self.user, self.from, What::Logout);
        }
    }
}

impl Connection {
    /// Startar skalet eller kommandot på kanalen.
    fn run(&mut self, command: Option<String>) -> bool {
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
        let mut cli = Cli::new(broker.clone(), by, self.privilege, self.enable_secret.clone());
        cli.set_rows(self.rows);
        tokio::spawn(shell(channel, cli, command, broker, session));
        true
    }
}

/// Kör kommandoraden på kanalen. Tolkningen sker i en egen tråd, eftersom
/// avläsningar och ändringar får ta tid.
async fn shell(
    channel: Channel<Msg>,
    mut cli: Cli,
    command: Option<String>,
    broker: Arc<Broker>,
    session: u64,
) {
    let (mut read, write) = channel.split();
    let (input, mut lines) = mpsc::channel::<Vec<u8>>(8);
    let (output, mut printed) = mpsc::channel::<Vec<u8>>(8);
    let interactive = command.is_none();
    // Skrivs innan utskriften stängs, så att utgångsstatusen alltid är känd då.
    let status = Arc::new(AtomicU64::new(0));
    let result = status.clone();
    let alive = broker.clone();
    std::thread::spawn(move || {
        let mut out = |b: Vec<u8>| {
            let _ = output.blocking_send(b);
        };
        if let Some(command) = command {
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
        } else {
            cli.start(&mut out);
            while let Some(data) = lines.blocking_recv() {
                if !cli.feed(&data, &mut out) {
                    break;
                }
            }
        }
        result.store(u64::from(cli.failed()), Ordering::SeqCst);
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
        while let Some(msg) = read.wait().await {
            match msg {
                ChannelMsg::Data { data } if interactive => {
                    broker.touch(session);
                    if input.send(data.to_vec()).await.is_err() {
                        break;
                    }
                }
                ChannelMsg::Close => break,
                ChannelMsg::Eof if interactive => break,
                _ => {}
            }
        }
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
    drop(input);
    let _ = write.exit_status(status.load(Ordering::SeqCst) as u32).await;
    let _ = write.eof().await;
    let _ = write.close().await;
}

impl Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _: &str,
        _: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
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
        let Some(found) = check_login(&cfg.users, user, password) else {
            lock(&broker.lockout).fail(node, self.from, now);
            broker.log(node, user, self.from, What::Denied);
            return Ok(Auth::reject());
        };
        let login = Login {
            user: found.clone(),
            enable_secret: cfg.enable_secret.clone(),
        };
        let Some(id) = broker.open(node, login.clone(), &self.from.to_string()) else {
            return Ok(Auth::reject());
        };
        self.session = Some(id);
        self.privilege = found.privilege;
        self.user = found.name.clone();
        self.enable_secret = cfg.enable_secret.clone();
        *lock(&self.authed) = Some(login);
        let mut open = lock(&self.door.shared.open);
        if let Some(i) = open.1.iter().position(|a| *a == self.from) {
            open.1.swap_remove(i);
        }
        drop(open);
        broker.log(node, &self.user, self.from, What::Login);
        Ok(Auth::Accept)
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
        if self.run(None) {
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
        if self.run(Some(command)) {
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
        _: &str,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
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
