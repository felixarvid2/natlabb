//! Värdens sida: uttaget, klienttrådarna och den enda sanningen om ritningen.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use anyhow::Context;
use serde_json::Value;

use super::ops::{self, Coll, Obj, Op};
use super::{
    BridgeLine, ClientMsg, ID_BLOCK, MAX_FROM_GUEST, MAX_GUESTS, PROTO, Person, Role, Sel, ServerMsg,
    clean_name, read_line, rights,
};
use crate::model::Topology;

/// Flest samtidiga anslutningar (gäster och väntande).
const MAX_CONNS: usize = 2 * MAX_GUESTS;
/// Meddelanden i kö till en gäst; full kö kopplar bort.
const QUEUE: usize = 256;
/// Flest händelser som hanteras per varv, så att fönstret inte låser sig.
const PER_TICK: usize = 64;
/// Takt: så många meddelanden per sekund, och så många i en skur.
const RATE: f64 = 200.0;
const BURST: f64 = 400.0;
/// Flest operationer i ett meddelande (gästen delar större ändringar). Kostnaden växer med antalet,
/// och ett meddelande får inte hålla fönstret länge.
const MAX_OPS: usize = super::guest::PER_MESSAGE;
/// Flest id-block per gäst och gäster som minns under en delning.
const MAX_BLOCKS: usize = 50;
const MAX_KNOWN: usize = 64;
/// Borttagna objekt att återställa, per den som tog bort: antal och byte. Äldst går först.
const MAX_GRAVES: usize = 200;
const MAX_GRAVE_BYTES: usize = 1024 * 1024;
/// Vem som skrev vilket fält senast, och vilka enheter gäster ändrat.
const MAX_WRITERS: usize = 10_000;
const MAX_CHANGED: usize = 200;
/// Så länge får en anslutning vänta på att godkännas.
const WAIT_LIMIT: Duration = Duration::from_secs(120);
/// Tätaste förslaget om bygge från en gäst.
const SUGGEST_EVERY: Duration = Duration::from_secs(10);
/// Så länge gäller listan över datorns gränssnitt.
const IFACES_FOR: Duration = Duration::from_secs(5);
/// Så länge får gästernas ändringar ta av ett varv; resten tas nästa.
const TICK_BUDGET: Duration = Duration::from_millis(30);

enum Event {
    Join {
        conn: u64,
        tx: SyncSender<String>,
        stream: UnixStream,
        ssh: String,
        proto: u32,
        name: String,
        token: String,
    },
    Msg(u64, ClientMsg),
    Gone(u64),
    List(SyncSender<String>),
}

struct Conn {
    id: u64,
    tx: SyncSender<String>,
    stream: UnixStream,
}

impl Conn {
    fn send(&self, m: &ServerMsg) -> bool {
        let Ok(s) = serde_json::to_string(m) else {
            return false;
        };
        let ok = self.tx.try_send(s).is_ok();
        if !ok {
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
        ok
    }
}

struct Guest {
    conn: Option<Conn>,
    name: String,
    token: String,
    ssh: String,
    /// `None` = väntar på värdens godkännande.
    role: Option<Role>,
    last_seq: u64,
    blocks: Vec<(u32, u32)>,
    cursor: Option<[f32; 2]>,
    selected: Option<Sel>,
    since: Instant,
    suggested: Option<Instant>,
}

/// Något värdens fönster ska visa.
#[derive(Clone, Debug, PartialEq)]
pub enum Note {
    Asks {
        id: u32,
        name: String,
        ssh: String,
    },
    Joined(String),
    Left(String),
    /// En gäst föreslår bygge.
    Suggests(String),
    /// Ett meddelande till värden själv.
    Text(String),
}

struct Tombstone {
    truth: Value,
    view: Value,
    by: String,
    /// Den som tog bort (0 = värden), i vilken ordning och hur stort.
    owner: u32,
    order: u64,
    bytes: usize,
}

pub struct Host {
    rx: Receiver<Event>,
    stop: Arc<AtomicBool>,
    path: PathBuf,
    guests: BTreeMap<u32, Guest>,
    next_guest: u32,
    pub name: String,
    pub cursor: Option<[f32; 2]>,
    pub selected: Option<Sel>,
    sent_presence: (Option<[f32; 2]>, Option<Sel>),
    /// Ritningen som senast synkades, och gästernas vy av den.
    truth: Topology,
    view: Value,
    rev: u64,
    writers: HashMap<(Obj, Vec<String>), (u64, u32)>,
    tombstones: HashMap<(Coll, u32), Tombstone>,
    buried: u64,
    /// Alla hemligheter som setts, och de som finns i ritningen nu.
    secrets: rights::Secrets,
    current: BTreeSet<String>,
    /// Satt när delningen måste avslutas, med skälet.
    pub ended: Option<String>,
    read_ifaces: fn() -> HashSet<String>,
    ifaces_read: Instant,
    pub(super) wait_limit: Duration,
    floor: u32,
    /// Värddatorns egna nätverksgränssnitt, som en gäst inte får döpa något till.
    pub host_ifaces: HashSet<String>,
    /// Enheter som gäster ändrat sedan förra bygget.
    pub changed_by_guests: BTreeSet<String>,
    notes: Vec<Note>,
    pinged: Instant,
    #[cfg(test)]
    inject: SyncSender<Event>,
}

/// Datorns egna gränssnitt just nu.
pub fn system_ifaces() -> HashSet<String> {
    std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

fn own_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let md = std::fs::symlink_metadata(dir)?;
    // SAFETY: geteuid har inga förutsättningar.
    if !md.is_dir() || md.uid() != unsafe { libc::geteuid() } {
        anyhow::bail!(
            "{} ägs inte av dig eller är inte en vanlig katalog.",
            dir.display()
        );
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Motpartens användare, enligt kärnan.
pub(super) fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut c = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: c och len pekar på minne av rätt storlek, och fd:n lever så länge s gör det.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut c as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (r == 0).then_some(c.uid)
}

impl Host {
    /// Börjar dela. `name` är värdens namn hos gästerna.
    pub fn start(name: &str, t: &Topology) -> anyhow::Result<Host> {
        Self::start_at(&super::socket_path(), name, t)
    }

    pub fn start_at(path: &Path, name: &str, t: &Topology) -> anyhow::Result<Host> {
        if let Some(dir) = path.parent() {
            own_dir(dir)?;
        }
        if path.exists() {
            if UnixStream::connect(path).is_ok() {
                anyhow::bail!("Ett annat Nätlabb delar redan en ritning här.");
            }
            let _ = std::fs::remove_file(path);
        }
        // umask 0177 under bind: uttaget blir 0600 direkt.
        // SAFETY: umask har inga förutsättningar.
        let old = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        // SAFETY: som ovan.
        unsafe { libc::umask(old) };
        let listener = bound.with_context(|| format!("kunde inte lyssna på {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let (tx, rx) = sync_channel::<Event>(256);
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        #[cfg(test)]
        let inject = tx.clone();
        std::thread::spawn(move || accept(listener, tx, stop2));
        let current = rights::text_secrets(t);
        let mut secrets = rights::Secrets::default();
        if secrets.learn(current.clone()).is_err() {
            anyhow::bail!("Ritningen har för många hemligheter för att kunna delas.");
        }
        let mut view = rights::fields(t);
        secrets.strike(&mut view);
        Ok(Host {
            rx,
            stop,
            path: path.to_path_buf(),
            guests: BTreeMap::new(),
            next_guest: 1,
            name: clean_name(name),
            cursor: None,
            selected: None,
            sent_presence: (None, None),
            truth: t.clone(),
            view,
            buried: 0,
            secrets,
            current,
            ended: None,
            read_ifaces: system_ifaces,
            ifaces_read: Instant::now(),
            wait_limit: WAIT_LIMIT,
            rev: 1,
            writers: HashMap::new(),
            tombstones: HashMap::new(),
            floor: t.next_id,
            host_ifaces: system_ifaces(),
            changed_by_guests: BTreeSet::new(),
            notes: Vec::new(),
            pinged: Instant::now(),
            #[cfg(test)]
            inject,
        })
    }

    /// Ett varv: skickar värdens ändringar och tar hand om det gästerna skickat. Ändrar `t`.
    pub fn tick(&mut self, t: &mut Topology) -> Vec<Note> {
        self.sync_local(t);
        let start = self.view.clone();
        let mut acks: HashMap<u32, u64> = HashMap::new();
        let mut authors = BTreeSet::new();
        let started = Instant::now();
        for _ in 0..PER_TICK {
            if started.elapsed() > TICK_BUDGET {
                break;
            }
            let Ok(e) = self.rx.try_recv() else { break };
            match e {
                Event::Msg(conn, ClientMsg::Ops { seq, base, ops }) => {
                    if let Some(id) = self.by_conn(conn) {
                        self.ops(id, seq, base, ops, t, &mut authors);
                        acks.insert(id, seq);
                    }
                }
                // En anslutning får se ändringarna före allt annat.
                e => self.event(e, t),
            }
        }
        if !acks.is_empty() || self.view != start {
            let by = authors.into_iter().collect::<Vec<_>>().join(", ");
            self.broadcast(&start, &by, &acks);
        }
        self.floor = self.floor.max(t.next_id);
        self.expire_waiting();
        self.presence();
        // Gästerna tar tystnad för ett avbrott.
        if self.pinged.elapsed() > Duration::from_secs(10) {
            self.pinged = Instant::now();
            for g in self.guests.values() {
                if let Some(c) = &g.conn {
                    c.send(&ServerMsg::Ping);
                }
            }
        }
        std::mem::take(&mut self.notes)
    }

    /// Värdens egna ändringar (även AI:ns).
    fn sync_local(&mut self, t: &mut Topology) {
        // Räknaren får aldrig backa förbi utlånade id.
        t.next_id = t.next_id.max(self.floor);
        // Utlånade id ändrar bara räknaren; då finns inget att visa.
        self.truth.next_id = t.next_id;
        if *t == self.truth {
            return;
        }
        if self.ended.is_some() {
            return;
        }
        // Bara det värden själv skrivit är nya hemligheter; en gästs lösenord fanns redan.
        let current = rights::text_secrets(t);
        let found: Vec<String> = current.difference(&self.current).cloned().collect();
        self.current = current;
        let Ok(fresh) = self.secrets.learn(found) else {
            self.end("För många hemligheter har setts under delningen, så den avslutades. Dela igen.");
            return;
        };
        let old = ops::doc(&self.truth);
        let mut view = rights::host_view(t, &old, &self.view, &self.secrets);
        fresh.strike(&mut view);
        let changes = ops::diff(&self.view, &view);
        if !changes.is_empty() {
            let name = self.name.clone();
            let shown = std::mem::take(&mut self.view);
            for c in &changes {
                match &c.op {
                    Op::Set { obj, path, .. } => {
                        self.wrote((*obj, path.clone()), 0);
                    }
                    Op::Remove { coll, id } => self.bury(*coll, *id, &old, &shown, &name, 0),
                    Op::Add { coll, value } => {
                        self.tombstones.remove(&(*coll, ops::id_of(value)));
                    }
                }
            }
            self.view = view;
            let start = shown;
            self.truth = t.clone();
            self.broadcast(&start, &name, &HashMap::new());
        } else {
            self.truth = t.clone();
        }
    }

    fn bury(&mut self, coll: Coll, id: u32, truth: &Value, view: &Value, by: &str, owner: u32) {
        let (Some(t), Some(v)) = (ops::item(truth, coll, id), ops::item(view, coll, id)) else {
            return;
        };
        self.buried += 1;
        let bytes = t.to_string().len() + v.to_string().len();
        self.tombstones.insert(
            (coll, id),
            Tombstone {
                truth: t.clone(),
                view: v.clone(),
                by: by.to_string(),
                owner,
                order: self.buried,
                bytes,
            },
        );
        loop {
            let mine = self.tombstones.iter().filter(|(_, s)| s.owner == owner);
            let (mut n, mut total, mut oldest) = (0, 0, None);
            for (key, s) in mine {
                n += 1;
                total += s.bytes;
                if oldest.is_none_or(|(o, _)| s.order < o) {
                    oldest = Some((s.order, *key));
                }
            }
            match oldest {
                Some((_, key)) if n > MAX_GRAVES || total > MAX_GRAVE_BYTES => {
                    self.tombstones.remove(&key);
                }
                _ => break,
            }
        }
    }

    fn wrote(&mut self, key: (Obj, Vec<String>), who: u32) {
        if self.writers.len() >= MAX_WRITERS && !self.writers.contains_key(&key) {
            // Den äldre halvan glöms: då uteblir bara ett meddelande om en krock.
            let mut revs: Vec<u64> = self.writers.values().map(|(r, _)| *r).collect();
            revs.sort_unstable();
            let middle = revs[revs.len() / 2];
            self.writers.retain(|_, (r, _)| *r > middle);
        }
        self.writers.insert(key, (self.rev + 1, who));
    }

    fn changed(&mut self, what: String) {
        if self.changed_by_guests.len() < MAX_CHANGED {
            self.changed_by_guests.insert(what);
        }
    }

    fn end(&mut self, why: &str) {
        self.ended = Some(why.to_string());
        self.stop();
    }

    fn expire_waiting(&mut self) {
        let limit = self.wait_limit;
        let late: Vec<u32> = self
            .guests
            .iter()
            .filter(|(_, g)| g.role.is_none() && g.since.elapsed() > limit)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            if let Some(c) = self.guests.remove(&id).and_then(|g| g.conn) {
                c.send(&ServerMsg::Error {
                    message: "Värden svarade inte i tid. Anslut igen.".into(),
                });
            }
        }
    }

    fn broadcast(&mut self, start: &Value, by: &str, acks: &HashMap<u32, u64>) {
        let ops: Vec<Op> = ops::diff(start, &self.view).into_iter().map(|c| c.op).collect();
        if !ops.is_empty() {
            self.rev += 1;
        }
        for (id, g) in &self.guests {
            let ack = acks.get(id).copied();
            if g.role.is_some()
                && (!ops.is_empty() || ack.is_some())
                && let Some(c) = &g.conn
            {
                c.send(&ServerMsg::Change {
                    rev: self.rev,
                    by: by.to_string(),
                    ops: ops.clone(),
                    ack,
                });
            }
        }
    }

    fn by_conn(&self, conn: u64) -> Option<u32> {
        self.guests
            .iter()
            .find(|(_, g)| g.conn.as_ref().is_some_and(|c| c.id == conn))
            .map(|(id, _)| *id)
    }

    fn tell(&mut self, id: u32, text: String) {
        if id == 0 {
            self.notes.push(Note::Text(text));
        } else if let Some(c) = self.guests.get(&id).and_then(|g| g.conn.as_ref()) {
            c.send(&ServerMsg::Notice { text });
        }
    }

    fn event(&mut self, e: Event, t: &mut Topology) {
        match e {
            Event::Join {
                conn,
                tx,
                stream,
                ssh,
                proto,
                name,
                token,
            } => {
                let conn = Conn { id: conn, tx, stream };
                self.join(conn, ssh, proto, &name, token);
            }
            Event::Gone(conn) => {
                let Some(id) = self.by_conn(conn) else { return };
                let Some(g) = self.guests.get_mut(&id) else { return };
                g.conn = None;
                g.cursor = None;
                let name = g.name.clone();
                if g.role.is_some() {
                    self.notes.push(Note::Left(name));
                    self.send_people();
                } else {
                    self.guests.remove(&id);
                }
            }
            Event::List(tx) => {
                let m = ServerMsg::People {
                    people: self.people(),
                };
                if let Ok(s) = serde_json::to_string(&m) {
                    let _ = tx.try_send(s);
                }
            }
            Event::Msg(conn, m) => {
                let Some(id) = self.by_conn(conn) else { return };
                let Some(g) = self.guests.get_mut(&id) else { return };
                if g.role.is_none() {
                    return;
                }
                match m {
                    ClientMsg::Presence { cursor, selected } => {
                        g.cursor = cursor.filter(|c| c.iter().all(|x| x.is_finite() && x.abs() <= 1e6));
                        g.selected = selected;
                        let m = ServerMsg::Presence {
                            from: id,
                            cursor: g.cursor,
                            selected,
                        };
                        for (other, g) in &self.guests {
                            if *other != id
                                && g.role.is_some()
                                && let Some(c) = &g.conn
                            {
                                c.send(&m);
                            }
                        }
                    }
                    ClientMsg::NeedIds => {
                        if g.role == Some(Role::Edit) && g.blocks.len() < MAX_BLOCKS {
                            let (start, end) = Self::block(&mut self.floor, t);
                            g.blocks.push((start, end));
                            if let Some(c) = &g.conn {
                                c.send(&ServerMsg::Ids { start, end });
                            }
                        }
                    }
                    ClientMsg::SuggestBuild => {
                        if g.suggested.is_some_and(|t| t.elapsed() < SUGGEST_EVERY) {
                            return;
                        }
                        g.suggested = Some(Instant::now());
                        let n = g.name.clone();
                        self.notes.push(Note::Suggests(n));
                    }
                    _ => {}
                }
            }
        }
    }

    fn join(&mut self, conn: Conn, ssh: String, proto: u32, name: &str, token: String) {
        let refuse = |message: &str| {
            conn.send(&ServerMsg::Error {
                message: message.to_string(),
            });
        };
        if proto != PROTO {
            refuse(&format!(
                "Värden har protokollversion {PROTO} och du har {proto}. Uppdatera Nätlabb så att ni har samma."
            ));
            return;
        }
        if token.len() < 16 || token.len() > 64 {
            refuse("Ogiltig anslutning.");
            return;
        }
        // Samma nyckel igen: en återanslutning.
        let known = self
            .guests
            .iter()
            .find(|(_, g)| g.token == token)
            .map(|(id, _)| *id);
        let connected = |g: &Guest| g.conn.is_some();
        if let Some(id) = known {
            let others = self
                .guests
                .iter()
                .filter(|(i, g)| **i != id && g.role.is_some() && connected(g))
                .count();
            let Some(g) = self.guests.get_mut(&id) else { return };
            if g.role.is_some() {
                if others >= MAX_GUESTS {
                    refuse("Ritningen har redan så många gäster den kan ha.");
                    return;
                }
                if let Some(old) = g.conn.replace(conn) {
                    let _ = old.stream.shutdown(std::net::Shutdown::Both);
                }
                g.ssh = ssh;
                self.welcome(id);
                return;
            }
            g.conn = Some(conn);
            if let Some(c) = &g.conn {
                c.send(&ServerMsg::Waiting);
            }
            return;
        }
        if let Some(why) = &self.ended {
            refuse(why);
            return;
        }
        let waiting = self.guests.values().filter(|g| g.role.is_none()).count();
        if waiting >= MAX_GUESTS || self.guests.len() >= MAX_KNOWN {
            refuse("För många väntar redan. Försök igen senare.");
            return;
        }
        let mut shown = clean_name(name);
        let taken = |n: &str, host: &str, guests: &BTreeMap<u32, Guest>| {
            n == host || guests.values().any(|g| g.name == n)
        };
        let base = shown.clone();
        let mut i = 2;
        while taken(&shown, &self.name, &self.guests) {
            shown = format!("{base} {i}");
            i += 1;
        }
        let id = self.next_guest;
        self.next_guest += 1;
        conn.send(&ServerMsg::Waiting);
        self.notes.push(Note::Asks {
            id,
            name: shown.clone(),
            ssh: ssh.clone(),
        });
        self.guests.insert(
            id,
            Guest {
                conn: Some(conn),
                name: shown,
                token,
                ssh,
                role: None,
                last_seq: 0,
                blocks: Vec::new(),
                cursor: None,
                selected: None,
                since: Instant::now(),
                suggested: None,
            },
        );
    }

    fn block(floor: &mut u32, t: &mut Topology) -> (u32, u32) {
        let start = t.next_id.max(*floor).max(1);
        let end = start.saturating_add(ID_BLOCK);
        t.next_id = end;
        *floor = end;
        (start, end)
    }

    fn welcome(&mut self, id: u32) {
        let people = self.people();
        let Some(g) = self.guests.get(&id) else { return };
        let (Some(c), Some(role)) = (&g.conn, g.role) else {
            return;
        };
        c.send(&ServerMsg::Welcome {
            you: id,
            rev: self.rev,
            role,
            doc: self.view.clone(),
            ids: g.blocks.last().copied().unwrap_or((0, 0)),
            last_seq: g.last_seq,
            people,
        });
        let name = g.name.clone();
        self.notes.push(Note::Joined(name));
        self.send_people();
    }

    /// Värden släpper in en väntande gäst.
    pub fn approve(&mut self, id: u32, role: Role, t: &mut Topology) {
        self.sync_local(t);
        let admitted = self
            .guests
            .values()
            .filter(|g| g.role.is_some() && g.conn.is_some())
            .count();
        let Some(g) = self.guests.get_mut(&id) else { return };
        if g.role.is_some() || role == Role::Host {
            return;
        }
        if admitted >= MAX_GUESTS {
            self.notes.push(Note::Text(
                "Ritningen har redan så många gäster den kan ha.".into(),
            ));
            return;
        }
        g.role = Some(role);
        g.blocks.push(Self::block(&mut self.floor, t));
        self.welcome(id);
    }

    pub fn set_role(&mut self, id: u32, role: Role) {
        let Some(g) = self.guests.get_mut(&id) else { return };
        if g.role.is_none() || role == Role::Host || g.role == Some(role) {
            return;
        }
        g.role = Some(role);
        if let Some(c) = &g.conn {
            c.send(&ServerMsg::Role { role });
        }
        self.send_people();
    }

    /// Kopplar bort en gäst (eller nekar en väntande). Nyckeln glöms, så nästa gång krävs ett
    /// nytt godkännande.
    pub fn kick(&mut self, id: u32, reason: &str) {
        if let Some(g) = self.guests.remove(&id)
            && let Some(c) = g.conn
        {
            c.send(&ServerMsg::Kicked {
                reason: reason.to_string(),
            });
        }
        self.send_people();
    }

    /// Slutar dela.
    pub fn stop(&mut self) {
        let ids: Vec<u32> = self.guests.keys().copied().collect();
        for id in ids {
            self.kick(id, "Värden slutade dela ritningen.");
        }
    }

    /// Värden och de gäster som är inne just nu.
    pub fn people(&self) -> Vec<Person> {
        let mut v = vec![Person {
            id: 0,
            name: self.name.clone(),
            role: Role::Host,
            selected: self.selected,
            cursor: self.cursor,
        }];
        v.extend(self.guests.iter().filter_map(|(id, g)| {
            let role = g.role?;
            g.conn.as_ref()?;
            Some(Person {
                id: *id,
                name: g.name.clone(),
                role,
                selected: g.selected,
                cursor: g.cursor,
            })
        }));
        v
    }

    /// De som väntar på godkännande: id, namn och ssh-uppgift.
    pub fn waiting(&self) -> Vec<(u32, String, String)> {
        self.guests
            .iter()
            .filter(|(_, g)| g.role.is_none() && g.conn.is_some())
            .map(|(id, g)| (*id, g.name.clone(), g.ssh.clone()))
            .collect()
    }

    fn send_people(&self) {
        let m = ServerMsg::People {
            people: self.people(),
        };
        for g in self.guests.values() {
            if g.role.is_some()
                && let Some(c) = &g.conn
            {
                c.send(&m);
            }
        }
    }

    /// Värdens pekare och markering till gästerna.
    fn presence(&mut self) {
        let now = (self.cursor, self.selected);
        if now == self.sent_presence {
            return;
        }
        self.sent_presence = now;
        let m = ServerMsg::Presence {
            from: 0,
            cursor: now.0,
            selected: now.1,
        };
        for g in self.guests.values() {
            if g.role.is_some()
                && let Some(c) = &g.conn
            {
                c.send(&m);
            }
        }
    }

    fn label(&self, obj: Obj, doc: &Value) -> String {
        match obj {
            Obj::Item(Coll::Nodes, id) => ops::item(doc, Coll::Nodes, id)
                .and_then(|n| n.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("en enhet")
                .to_string(),
            Obj::Item(Coll::Links, _) => "en kabel".into(),
            Obj::Lab => "ritningen".into(),
        }
    }

    /// En gästs ändring.
    fn ops(
        &mut self,
        id: u32,
        seq: u64,
        base: u64,
        ops: Vec<Op>,
        t: &mut Topology,
        authors: &mut BTreeSet<String>,
    ) {
        let Some(g) = self.guests.get_mut(&id) else { return };
        if seq <= g.last_seq || g.role.is_none() {
            return;
        }
        g.last_seq = seq;
        let name = g.name.clone();
        if g.role != Some(Role::Edit) {
            return self.tell(id, "Du får bara titta på ritningen.".into());
        }
        let blocks = g.blocks.clone();
        if let Err(why) = self.apply_guest(id, base, ops, &name, &blocks, t) {
            self.tell(id, why);
        } else {
            authors.insert(name);
        }
    }

    fn apply_guest(
        &mut self,
        id: u32,
        base: u64,
        list: Vec<Op>,
        name: &str,
        blocks: &[(u32, u32)],
        t: &mut Topology,
    ) -> Result<(), String> {
        if list.len() > MAX_OPS {
            return Err("Ändringen är för stor.".into());
        }
        if self.ifaces_read.elapsed() > IFACES_FOR {
            self.ifaces_read = Instant::now();
            self.host_ifaces = (self.read_ifaces)();
        }
        let unreadable = |_| "Ändringen går inte att läsa.".to_string();
        let mut cand = self.view.clone();
        let mut back = HashMap::new();
        let mut gone = Vec::new();
        for mut op in list {
            if !ops::bounded(&op) {
                return Err("Ändringen är för stor.".into());
            }
            match &mut op {
                Op::Set { obj, .. } => {
                    if let Obj::Item(c, i) = *obj
                        && ops::item(&cand, c, i).is_none()
                    {
                        let grave = self.tombstones.get(&(c, i));
                        let by = grave.map_or("någon", |s| s.by.as_str());
                        let what = grave
                            .and_then(|s| s.view.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or(if c == Coll::Nodes { "En enhet" } else { "En kabel" });
                        gone.push(format!("{what} togs bort av {by}."));
                        continue;
                    }
                }
                Op::Add { coll, value } => {
                    *value = ops::canonical_item(*coll, value).map_err(unreadable)?;
                    let new = ops::id_of(value);
                    if ops::item(&cand, *coll, new).is_some() {
                        continue;
                    }
                    // Bara det gästen själv tog bort får läggas tillbaka.
                    let mine = self.tombstones.get(&(*coll, new)).filter(|s| s.owner == id);
                    if let Some(grave) = mine {
                        back.insert((*coll, new), grave.view.clone());
                    } else if !blocks.iter().any(|(a, b)| (*a..*b).contains(&new)) {
                        return Err("Id:t hör inte till dig.".into());
                    } else {
                        rename(&cand, *coll, value);
                    }
                }
                Op::Remove { .. } => {}
            }
            ops::apply(&mut cand, &op);
        }
        // Allt prövas i den form ritningen själv har, inte i gästens JSON.
        let mut cand_read = ops::topology(&cand).map_err(unreadable)?;
        let cand = ops::doc(&cand_read);
        rights::check(&self.view, &cand, &back, &self.host_ifaces)?;
        // Borttagna objekt finns kvar att återställa ur.
        let before = ops::doc(&self.truth);
        let mut truth = before.clone();
        let mut view = self.view.clone();
        for key in back.keys() {
            if let Some(s) = self.tombstones.get(key) {
                ops::apply(
                    &mut view,
                    &Op::Add {
                        coll: key.0,
                        value: s.view.clone(),
                    },
                );
                ops::apply(
                    &mut truth,
                    &Op::Add {
                        coll: key.0,
                        value: s.truth.clone(),
                    },
                );
            }
        }
        let merged = rights::restore(&cand, Some(&view), Some(&truth))?;
        let mut next = ops::topology(&merged).map_err(unreadable)?;
        next.next_id = t.next_id;
        next.here = self.truth.here;
        keep_order(&mut next, &self.truth);
        // En gäst får inte ändra labbtesterna, så värden låter dem följa med ett namnbyte.
        for old in &self.truth.nodes {
            if let Some(new) = next.node(old.id).map(|n| n.name.clone())
                && new != old.name
            {
                crate::labbtest::rename(&mut next, &old.name, &new);
                crate::labbtest::rename(&mut cand_read, &old.name, &new);
            }
        }
        // På värdens riktiga ritning: vad når värdens nät före och efter?
        super::reach::check(&self.truth, &next)?;
        // Gästens ändring visas som den skrevs, bara med hemliga fält dolda. Ströks den som värdens
        // text gick det att gissa hemligheter genom att se vad som blev dolt.
        let new_view = rights::fields(&cand_read);
        let changes = ops::diff(&self.view, &new_view);
        for key in back.keys() {
            self.tombstones.remove(key);
        }
        self.current = rights::text_secrets(&next);
        let mut told = BTreeSet::new();
        let shown = std::mem::take(&mut self.view);
        for c in &changes {
            match &c.op {
                Op::Set { value: Some(v), .. } | Op::Add { value: v, .. } => {
                    self.secrets.wrote(v, &new_view);
                }
                _ => {}
            }
        }
        for c in &changes {
            match &c.op {
                Op::Set { obj, path, .. } => {
                    let key = (*obj, path.clone());
                    if let Some(&(rev, who)) = self.writers.get(&key)
                        && who != id
                        && rev > base
                        && told.insert(who)
                    {
                        let what = self.label(*obj, &new_view);
                        self.tell(
                            who,
                            format!("{name} ändrade samma sak på {what} efter dig. Din ändring skrevs över."),
                        );
                    }
                    self.wrote(key, id);
                    if path.first().is_none_or(|p| p != "pos") {
                        self.changed(self.label(*obj, &new_view));
                    }
                }
                Op::Remove { coll, id: gone } => {
                    self.bury(*coll, *gone, &before, &shown, name, id);
                    let what = self.label(Obj::Item(*coll, *gone), &shown);
                    self.changed(what);
                }
                Op::Add { coll, value } => {
                    let what = self.label(Obj::Item(*coll, ops::id_of(value)), &new_view);
                    self.changed(what);
                }
            }
        }
        for m in gone {
            self.tell(id, m);
        }
        self.view = new_view;
        self.truth = next.clone();
        *t = next;
        Ok(())
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.stop();
        self.stop.store(true, Ordering::SeqCst);
        // Väck accept-tråden så att den ser stoppflaggan.
        let _ = UnixStream::connect(&self.path);
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Gäster utan uttag och trådar, så att proven bestämmer i vilken ordning allt kommer fram.
#[cfg(test)]
impl Host {
    pub(super) fn view(&self) -> &Value {
        &self.view
    }

    /// Byter hur datorns gränssnitt läses, och låter nästa ändring läsa på nytt.
    pub(super) fn fake_ifaces(&mut self, read: fn() -> HashSet<String>) {
        self.read_ifaces = read;
        self.host_ifaces = read();
        self.ifaces_read = Instant::now();
    }

    pub(super) fn age_ifaces(&mut self) {
        self.ifaces_read = Instant::now() - IFACES_FOR * 2;
    }

    pub(super) fn graves(&self) -> usize {
        self.tombstones.len()
    }

    pub(super) fn fake_join(&mut self, conn: u64, proto: u32, name: &str, token: &str) -> Receiver<String> {
        let (tx, rx) = sync_channel(QUEUE * 64);
        let (stream, _) = UnixStream::pair().unwrap();
        let e = Event::Join {
            conn,
            tx,
            stream,
            ssh: "10.0.0.2 1 10.0.0.1 22".into(),
            proto,
            name: name.into(),
            token: token.into(),
        };
        self.inject.send(e).unwrap();
        rx
    }

    pub(super) fn fake_msg(&mut self, conn: u64, m: ClientMsg) {
        self.inject.send(Event::Msg(conn, m)).unwrap();
    }

    pub(super) fn fake_gone(&mut self, conn: u64) {
        self.inject.send(Event::Gone(conn)).unwrap();
    }
}

/// Samma ordning på enheter och kablar som förut; nya läggs sist.
fn keep_order(next: &mut Topology, old: &Topology) {
    let at: HashMap<u32, usize> = old.nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
    next.nodes
        .sort_by_key(|n| at.get(&n.id).copied().unwrap_or(usize::MAX));
    let at: HashMap<u32, usize> = old.links.iter().enumerate().map(|(i, l)| (l.id, i)).collect();
    next.links
        .sort_by_key(|l| at.get(&l.id).copied().unwrap_or(usize::MAX));
}

/// Två som lägger till samtidigt får inte samma namn eller samma port: den senare döps om.
fn rename(doc: &Value, coll: Coll, value: &mut Value) {
    match coll {
        Coll::Nodes => {
            let names: HashSet<&str> = ops::items(doc, coll)
                .iter()
                .filter_map(|n| n.get("name").and_then(Value::as_str))
                .collect();
            let Some(name) = value.get("name").and_then(Value::as_str) else {
                return;
            };
            if names.contains(name) {
                let stem = name.trim_end_matches(|c: char| c.is_ascii_digit()).to_string();
                if let Some(free) = (1..10_000)
                    .map(|i| format!("{stem}{i}"))
                    .find(|n| !names.contains(n.as_str()))
                {
                    value["name"] = free.into();
                }
            }
        }
        Coll::Links => {
            for end in ["a", "b"] {
                let Some(node) = value.pointer(&format!("/{end}/node")).and_then(Value::as_u64) else {
                    continue;
                };
                let Some(name) = value
                    .pointer(&format!("/{end}/iface/name"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let mut used = HashSet::new();
                for l in ops::items(doc, coll) {
                    for e in ["a", "b"] {
                        if let Some(n) = l.pointer(&format!("/{e}/iface/name")).and_then(Value::as_str)
                            && l.pointer(&format!("/{e}/node")).and_then(Value::as_u64) == Some(node)
                        {
                            used.insert(n.to_string());
                        }
                    }
                }
                if !used.contains(name) {
                    continue;
                }
                let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
                if let Some(free) = (0..10_000)
                    .map(|i| format!("{stem}{i}"))
                    .find(|n| !used.contains(n) && n.len() <= 15)
                {
                    value[end]["iface"]["name"] = free.into();
                }
            }
        }
    }
}

fn accept(listener: UnixListener, tx: SyncSender<Event>, stop: Arc<AtomicBool>) {
    let conns = Arc::new(AtomicUsize::new(0));
    let mut next = 0u64;
    for s in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(s) = s else { continue };
        // Bara den egna användaren (uttaget är redan 0600; det här är bältet till hängslena).
        // SAFETY: geteuid har inga förutsättningar.
        if peer_uid(&s) != Some(unsafe { libc::geteuid() }) {
            continue;
        }
        if conns.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            conns.fetch_sub(1, Ordering::SeqCst);
            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
            refuse(&s, "För många anslutningar. Försök igen senare.");
            continue;
        }
        next += 1;
        let (tx, conns, id) = (tx.clone(), conns.clone(), next);
        std::thread::spawn(move || {
            serve(s, id, &tx);
            conns.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn refuse(mut s: &UnixStream, message: &str) {
    let m = ServerMsg::Error {
        message: message.to_string(),
    };
    if let Ok(m) = serde_json::to_string(&m) {
        let _ = writeln!(s, "{m}");
    }
}

/// En anslutning: först eventuellt brons rad, sedan hälsningen och därefter meddelanden.
fn serve(stream: UnixStream, conn: u64, tx: &SyncSender<Event>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let (Ok(mut out), Ok(shut), Ok(reading)) = (stream.try_clone(), stream.try_clone(), stream.try_clone())
    else {
        return;
    };
    let mut reader = BufReader::new(reading);
    let mut ssh = None;
    let mut line = match read_line(&mut reader, MAX_FROM_GUEST) {
        Ok(Some(l)) => l,
        _ => return,
    };
    if let Ok(b) = serde_json::from_slice::<BridgeLine>(&line) {
        ssh = Some(b.bridge.ssh);
        line = match read_line(&mut reader, MAX_FROM_GUEST) {
            Ok(Some(l)) => l,
            _ => return,
        };
    }
    let (out_tx, out_rx) = sync_channel::<String>(QUEUE);
    match serde_json::from_slice::<ClientMsg>(&line) {
        Ok(ClientMsg::Hello { proto, name, token }) => {
            let e = Event::Join {
                conn,
                tx: out_tx,
                stream: shut,
                ssh: ssh.unwrap_or_default(),
                proto,
                name,
                token,
            };
            if tx.send(e).is_err() {
                return;
            }
        }
        // Listan lämnas bara ut till den egna datorn, inte genom bron.
        Ok(ClientMsg::List) if ssh.is_none() => {
            if tx.send(Event::List(out_tx)).is_ok()
                && let Ok(s) = out_rx.recv_timeout(Duration::from_secs(10))
            {
                let _ = writeln!(out, "{s}");
            }
            return;
        }
        _ => return refuse(&out, "Ogiltig hälsning. Har ni samma version av Nätlabb?"),
    }
    let writer = std::thread::spawn(move || {
        while let Ok(s) = out_rx.recv() {
            if out
                .write_all(s.as_bytes())
                .and_then(|_| out.write_all(b"\n"))
                .is_err()
            {
                break;
            }
        }
        // Sändaren är släppt (bortkopplad) eller skrivningen misslyckades.
        let _ = out.shutdown(std::net::Shutdown::Both);
    });
    // Gästen pingar var tionde sekund.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(40)));
    let mut tokens = BURST;
    let mut last = Instant::now();
    let mut bad = 0;
    loop {
        let line = match read_line(&mut reader, MAX_FROM_GUEST) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    refuse(&stream, "Meddelandet är för stort.");
                }
                break;
            }
        };
        let now = Instant::now();
        tokens = (tokens + now.duration_since(last).as_secs_f64() * RATE).min(BURST) - 1.0;
        last = now;
        if tokens < 0.0 {
            refuse(&stream, "För många meddelanden på kort tid.");
            break;
        }
        match serde_json::from_slice::<ClientMsg>(&line) {
            Ok(ClientMsg::Ping | ClientMsg::Hello { .. } | ClientMsg::List) => {}
            Ok(ClientMsg::Leave) => break,
            Ok(m) => {
                if tx.send(Event::Msg(conn, m)).is_err() {
                    break;
                }
            }
            Err(_) => {
                bad += 1;
                if bad > 10 {
                    refuse(&stream, "Trasiga meddelanden.");
                    break;
                }
            }
        }
    }
    let _ = tx.send(Event::Gone(conn));
    let _ = stream.shutdown(std::net::Shutdown::Both);
    drop(writer);
}
