//! Gästens sida: `ssh` till värddatorn, väntande ändringar och återanslutning.

use std::collections::{HashMap, VecDeque};
use std::io::{BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::ops::{self, Change, Coll, Op};
use super::{ClientMsg, MAX_FROM_GUEST, MAX_TO_GUEST, PROTO, Person, Role, Sel, ServerMsg, read_line};
use crate::model::Topology;

const PING: Duration = Duration::from_secs(10);
const SILENCE: Duration = Duration::from_secs(45);
/// Flest operationer i ett meddelande; större ändringar delas.
pub(super) const PER_MESSAGE: usize = 200;
/// Flest väntande ändringar.
const MAX_PENDING: usize = 10_000;

/// Vad gästen har: värdens vy och sina egna ändringar som inte kvitterats.
#[derive(Default)]
pub struct Doc {
    server: Value,
    pending: VecDeque<(u64, Vec<Change>)>,
    shown: Topology,
    next_seq: u64,
}

impl Doc {
    /// Första bilden, eller hela bilden igen efter ett avbrott. Ger ändringarna som ska skickas
    /// om och antalet som inte kunde bli kvar för att någon annan ändrat under tiden.
    pub fn welcome(&mut self, view: Value, last_seq: u64, t: &mut Topology) -> (Vec<(u64, Vec<Op>)>, usize) {
        self.server = view;
        self.pending.retain(|(seq, _)| *seq > last_seq);
        self.next_seq = self.next_seq.max(last_seq);
        let mut doc = self.server.clone();
        let mut lost = 0;
        let mut resend = Vec::new();
        for (seq, changes) in std::mem::take(&mut self.pending) {
            let mut kept = Vec::new();
            for c in changes {
                if still_valid(&doc, &c) && ops::apply(&mut doc, &c.op) {
                    kept.push(c);
                } else {
                    lost += 1;
                }
            }
            if !kept.is_empty() {
                resend.push((seq, kept.iter().map(|c| c.op.clone()).collect()));
                self.pending.push_back((seq, kept));
            }
        }
        self.show(doc, t);
        (resend, lost)
    }

    /// Det gästen ändrat sedan sist, att skicka.
    pub fn local(&mut self, t: &Topology) -> Vec<(u64, Vec<Op>)> {
        if *t == self.shown {
            return Vec::new();
        }
        let changes = ops::diff(&ops::doc(&self.shown), &ops::doc(t));
        self.shown = t.clone();
        let mut out = Vec::new();
        for chunk in changes.chunks(PER_MESSAGE) {
            if self.pending.len() >= MAX_PENDING {
                break;
            }
            self.next_seq += 1;
            out.push((self.next_seq, chunk.iter().map(|c| c.op.clone()).collect()));
            self.pending.push_back((self.next_seq, chunk.to_vec()));
        }
        out
    }

    /// Värdens ändring. `ack` är gästens ändring som nu är med (eller nekad).
    pub fn change(&mut self, list: &[Op], ack: Option<u64>, t: &mut Topology) {
        for op in list {
            ops::apply(&mut self.server, op);
        }
        if let Some(a) = ack {
            self.pending.retain(|(seq, _)| *seq > a);
        }
        let mut doc = self.server.clone();
        for (_, changes) in &self.pending {
            for c in changes {
                ops::apply(&mut doc, &c.op);
            }
        }
        self.show(doc, t);
    }

    fn show(&mut self, doc: Value, t: &mut Topology) {
        // En ritning som inte går att läsa visas inte; den förra ligger kvar.
        if let Ok(mut next) = ops::topology(&doc) {
            next.next_id = t.next_id;
            self.shown = next.clone();
            *t = next;
        }
    }

    /// Stryker en ändring som inte går att skicka.
    fn forget(&mut self, seq: u64, t: &mut Topology) {
        self.pending.retain(|(s, _)| *s != seq);
        self.change(&[], None, t);
    }

    pub fn server(&self) -> &Value {
        &self.server
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}

/// Får en väntande ändring skickas om? Bara om ingen annan ändrat samma sak.
fn still_valid(doc: &Value, c: &Change) -> bool {
    match &c.op {
        Op::Set { obj, path, value } => {
            let now = ops::get(doc, *obj, path);
            now == c.before.as_ref() || now == value.as_ref()
        }
        Op::Add { coll, value } => ops::item(doc, *coll, ops::id_of(value)).is_none(),
        Op::Remove { coll, id } => ops::item(doc, *coll, *id) == c.before.as_ref(),
    }
}

/// Ryms meddelandet hos värden?
fn fits(s: &str) -> bool {
    s.len() < MAX_FROM_GUEST
}

struct Link {
    child: Child,
    tx: SyncSender<String>,
    rx: Receiver<Result<ServerMsg, String>>,
    errors: Arc<Mutex<String>>,
}

impl Link {
    fn send(&self, m: &ClientMsg) -> bool {
        let Ok(s) = serde_json::to_string(m) else {
            return false;
        };
        fits(&s) && self.tx.try_send(s).is_ok()
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(mut command: Command) -> std::io::Result<Link> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (Some(mut stdin), Some(stdout), Some(mut stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err(std::io::Error::other("kunde inte koppla ssh"));
    };
    let (tx, out_rx) = sync_channel::<String>(256);
    let (in_tx, rx) = sync_channel(256);
    let errors = Arc::new(Mutex::new(String::new()));
    let e = errors.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok(n @ 1..) = stderr.read(&mut buf) {
            let mut e = e.lock().unwrap_or_else(|e| e.into_inner());
            if e.len() < 2000 {
                e.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }
    });
    std::thread::spawn(move || {
        while let Ok(s) = out_rx.recv() {
            if writeln!(stdin, "{s}").and_then(|_| stdin.flush()).is_err() {
                break;
            }
        }
    });
    std::thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        loop {
            let m = match read_line(&mut r, MAX_TO_GUEST) {
                Ok(Some(l)) => serde_json::from_slice::<ServerMsg>(&l)
                    .map_err(|_| "Värden skickade något som inte går att läsa.".to_string()),
                Ok(None) => break,
                Err(e) => Err(e.to_string()),
            };
            let stop = m.is_err();
            if in_tx.send(m).is_err() || stop {
                break;
            }
        }
    });
    Ok(Link {
        child,
        tx,
        rx,
        errors,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Connecting,
    /// Väntar på att värden släpper in.
    Waiting,
    Active,
    /// Anslutningen tappades; försöker igen.
    Retrying,
    /// Slut, med skälet.
    Ended(String),
}

pub struct Guest {
    pub target: String,
    name: String,
    token: String,
    command: Box<dyn Fn() -> Result<Command, String>>,
    link: Option<Link>,
    pub state: State,
    pub you: u32,
    pub role: Role,
    pub people: Vec<Person>,
    pub doc: Doc,
    /// Har värden släppt in en gång? Då finns ritningen och det går att försöka igen.
    pub joined: bool,
    rev: u64,
    ids: (u32, u32),
    asked_ids: bool,
    heard: Instant,
    pinged: Instant,
    retry_at: Instant,
    wait: Duration,
    presence: (Option<[f32; 2]>, Option<Sel>),
    flushed: Instant,
}

/// En slumpad nyckel.
fn token() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    if ring::rand::SystemRandom::new().fill(&mut b).is_err() {
        // Utan slump går återanslutningen inte att känna igen; hellre en ny gäst än en gissbar.
        return String::new();
    }
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// `ssh` till värddatorn och bron där.
pub fn ssh_bridge(target: &str) -> Result<Command, String> {
    crate::machines::ssh_to(target, &["natlabb", "samtid-bro"])
}

impl Guest {
    pub fn new(target: &str, name: &str) -> Result<Guest, String> {
        crate::machines::valid_target(target)?;
        let t = target.to_string();
        Ok(Self::with_command(target, name, Box::new(move || ssh_bridge(&t))))
    }

    pub fn with_command(
        target: &str,
        name: &str,
        command: Box<dyn Fn() -> Result<Command, String>>,
    ) -> Guest {
        let now = Instant::now();
        let mut g = Guest {
            target: target.to_string(),
            name: super::clean_name(name),
            token: token(),
            command,
            link: None,
            state: State::Connecting,
            you: 0,
            role: Role::View,
            people: Vec::new(),
            doc: Doc::default(),
            joined: false,
            rev: 0,
            ids: (0, 0),
            asked_ids: false,
            heard: now,
            pinged: now,
            retry_at: now,
            wait: Duration::from_secs(1),
            presence: (None, None),
            flushed: now,
        };
        g.connect();
        g
    }

    fn connect(&mut self) {
        let link = (self.command)().and_then(|c| start(c).map_err(|e| e.to_string()));
        match link {
            Ok(l) => {
                l.send(&ClientMsg::Hello {
                    proto: PROTO,
                    name: self.name.clone(),
                    token: self.token.clone(),
                });
                self.link = Some(l);
                self.heard = Instant::now();
                self.pinged = Instant::now();
            }
            Err(e) => self.lost(e),
        }
    }

    /// Anslutningen bröts.
    fn lost(&mut self, why: String) {
        let said = self.link.take().map(|l| {
            let e = l.errors.lock().unwrap_or_else(|e| e.into_inner()).clone();
            e.trim().lines().last().unwrap_or_default().to_string()
        });
        if self.joined {
            self.state = State::Retrying;
            self.retry_at = Instant::now() + self.wait;
            self.wait = (self.wait * 2).min(Duration::from_secs(10));
        } else {
            let said = said.filter(|s| !s.is_empty()).unwrap_or(why);
            self.state = State::Ended(format!("Kunde inte ansluta till {}: {said}", self.target));
        }
    }

    pub fn leave(&mut self) {
        if let Some(l) = &self.link {
            l.send(&ClientMsg::Leave);
        }
        self.state = State::Ended("Du lämnade ritningen.".into());
        self.link = None;
    }

    pub fn suggest_build(&mut self) {
        if let Some(l) = &self.link {
            l.send(&ClientMsg::SuggestBuild);
        }
    }

    /// Gästens ändringar köas, även under ett avbrott, och skickas om det går.
    fn flush(&mut self, t: &mut Topology, notes: &mut Vec<String>) {
        if !self.joined {
            return;
        }
        if self.role != Role::Edit {
            // En som bara tittar får inte behålla egna ändringar.
            self.doc.change(&[], None, t);
            return;
        }
        self.flushed = Instant::now();
        for (seq, ops) in self.doc.local(t) {
            let m = ClientMsg::Ops {
                seq,
                base: self.rev,
                ops,
            };
            if serde_json::to_string(&m).is_ok_and(|s| !fits(&s)) {
                self.doc.forget(seq, t);
                notes.push("Ändringen var för stor att skicka.".into());
            } else if let Some(l) = &self.link
                && self.state == State::Active
                && !l.send(&m)
            {
                self.lost("kön till värden blev full".into());
            }
        }
    }

    /// Ett varv: skickar det som ändrats i `t` och tar emot värdens. Ger meddelanden att visa.
    pub fn tick(&mut self, t: &mut Topology) -> Vec<String> {
        let mut notes = Vec::new();
        if matches!(self.state, State::Ended(_)) {
            return notes;
        }
        if self.state == State::Retrying && self.link.is_none() && Instant::now() >= self.retry_at {
            self.connect();
        }
        let mut incoming = Vec::new();
        let mut broken = None;
        if let Some(link) = &self.link {
            while incoming.len() < 64 {
                match link.rx.try_recv() {
                    Ok(Ok(m)) => incoming.push(m),
                    Ok(Err(e)) => {
                        broken = Some(e);
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        broken = Some("anslutningen stängdes".into());
                        break;
                    }
                }
            }
        }
        // Gästens egna ändringar tas före värdens, annars skrevs de över. Under ett drag räcker
        // några gånger i sekunden.
        if !incoming.is_empty() || self.flushed.elapsed() >= Duration::from_millis(30) {
            self.flush(t, &mut notes);
        }
        for m in incoming {
            self.heard = Instant::now();
            self.message(m, t, &mut notes);
        }
        if let Some(e) = broken
            && !matches!(self.state, State::Ended(_))
        {
            self.lost(e);
        }
        if let Some(l) = &self.link {
            if self.pinged.elapsed() > PING {
                l.send(&ClientMsg::Ping);
                self.pinged = Instant::now();
            }
            if self.joined && self.state == State::Active {
                if self.role == Role::Edit && t.next_id + 100 >= self.ids.1 && !self.asked_ids {
                    self.asked_ids = l.send(&ClientMsg::NeedIds);
                }
                if self.heard.elapsed() > SILENCE {
                    self.lost("värden svarar inte".into());
                }
            }
        }
        notes
    }

    fn message(&mut self, m: ServerMsg, t: &mut Topology, notes: &mut Vec<String>) {
        match m {
            ServerMsg::Waiting => {
                if !self.joined {
                    self.state = State::Waiting;
                }
            }
            ServerMsg::Error { message } | ServerMsg::Kicked { reason: message } => {
                self.link = None;
                self.state = State::Ended(message);
            }
            ServerMsg::Welcome {
                you,
                rev,
                role,
                doc,
                ids,
                last_seq,
                people,
            } => {
                self.you = you;
                self.rev = rev;
                self.role = role;
                self.people = people;
                if !self.joined {
                    self.ids = ids;
                    t.next_id = ids.0;
                    self.doc = Doc::default();
                }
                let (resend, lost) = self.doc.welcome(doc, last_seq, t);
                if lost > 0 {
                    notes.push(format!(
                        "{lost} av dina ändringar kunde inte skickas, för att ritningen ändrats under avbrottet."
                    ));
                }
                if let Some(l) = &self.link {
                    for (seq, ops) in resend {
                        l.send(&ClientMsg::Ops { seq, base: rev, ops });
                    }
                }
                self.joined = true;
                self.state = State::Active;
                self.wait = Duration::from_secs(1);
                self.asked_ids = false;
                self.presence = (None, None);
            }
            _ if !self.joined => {}
            ServerMsg::Change { rev, by, ops, ack } => {
                self.rev = rev;
                for op in &ops {
                    if let Op::Remove {
                        coll: Coll::Nodes,
                        id,
                    } = op
                        && let Some(name) = ops::item(self.doc.server(), Coll::Nodes, *id)
                            .and_then(|n| n.get("name"))
                            .and_then(Value::as_str)
                        && self
                            .people
                            .iter()
                            .any(|p| p.id == self.you && p.selected == Some(Sel::Node(*id)))
                    {
                        notes.push(format!("{name} togs bort av {by}."));
                    }
                }
                self.doc.change(&ops, ack, t);
            }
            ServerMsg::People { people } => self.people = people,
            ServerMsg::Presence {
                from,
                cursor,
                selected,
            } => {
                if let Some(p) = self.people.iter_mut().find(|p| p.id == from) {
                    p.cursor = cursor;
                    p.selected = selected;
                }
            }
            ServerMsg::Notice { text } => {
                if notes.len() < 5 {
                    notes.push(text.chars().take(300).collect());
                }
            }
            ServerMsg::Role { role } => {
                self.role = role;
                self.asked_ids = false;
                notes.push(format!("Din roll är nu: {}", role.label()));
            }
            ServerMsg::Ids { start, end } => {
                self.ids = (start, end);
                self.asked_ids = false;
                t.next_id = start;
            }
            ServerMsg::Ping => {}
        }
    }

    /// Gästens pekare och markering.
    pub fn presence(&mut self, cursor: Option<[f32; 2]>, selected: Option<Sel>) {
        if self.presence == (cursor, selected) {
            return;
        }
        if let Some(p) = self.people.iter_mut().find(|p| p.id == self.you) {
            p.selected = selected;
        }
        if let Some(l) = &self.link
            && self.state == State::Active
            && l.send(&ClientMsg::Presence { cursor, selected })
        {
            self.presence = (cursor, selected);
        }
    }

    /// Kopplar ner utan att säga till, för att prova återanslutningen.
    pub fn drop_link(&mut self) {
        self.link = None;
        self.lost("bruten".into());
    }

    /// Värdens löpnummer senast.
    pub fn rev(&self) -> u64 {
        self.rev
    }

    pub fn names(&self) -> HashMap<u32, String> {
        self.people.iter().map(|p| (p.id, p.name.clone())).collect()
    }
}
