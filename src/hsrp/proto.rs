//! HSRP-paketen och tillståndsmaskinen (RFC 2281), utan nät.
//!
//! Version 1 är 20 byte. Version 2 är TLV:er: gruppens läge (typ 1) och
//! lösenordet i klartext (typ 3). MD5-autentisering stöds inte.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::State;

/// Längsta paket som läses. Längre kastas.
pub const MAX_PACKET: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    Hello,
    Coup,
    Resign,
}

/// Ett tolkat paket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub v2: bool,
    pub opcode: Opcode,
    pub state: State,
    pub hello: u16,
    pub hold: u16,
    pub priority: u8,
    pub group: u16,
    /// Högst 8 byte utan de avslutande nollorna.
    pub auth: Vec<u8>,
    pub vip: Ipv4Addr,
}

fn auth_bytes(auth: &[u8]) -> [u8; 8] {
    let mut out = [0; 8];
    for (o, b) in out.iter_mut().zip(auth) {
        *o = *b;
    }
    out
}

fn trimmed(auth: &[u8]) -> Vec<u8> {
    let end = auth.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    auth[..end].to_vec()
}

fn state_v1(s: State) -> u8 {
    match s {
        State::Initial => 0,
        State::Learn => 1,
        State::Listen => 2,
        State::Speak => 4,
        State::Standby => 8,
        State::Active => 16,
    }
}

fn state_v2(s: State) -> u8 {
    match s {
        State::Initial => 1,
        State::Learn => 2,
        State::Listen => 3,
        State::Speak => 4,
        State::Standby => 5,
        State::Active => 6,
    }
}

const STATES: [State; 6] = [
    State::Initial,
    State::Learn,
    State::Listen,
    State::Speak,
    State::Standby,
    State::Active,
];

fn opcode(b: u8) -> Option<Opcode> {
    match b {
        0 => Some(Opcode::Hello),
        1 => Some(Opcode::Coup),
        2 => Some(Opcode::Resign),
        _ => None,
    }
}

/// Paketet som byte. `mac` är avsändarens egen (bara version 2).
pub fn encode(p: &Packet, mac: [u8; 6]) -> Vec<u8> {
    let op = match p.opcode {
        Opcode::Hello => 0,
        Opcode::Coup => 1,
        Opcode::Resign => 2,
    };
    if !p.v2 {
        let mut b = vec![
            0,
            op,
            state_v1(p.state),
            p.hello.min(255) as u8,
            p.hold.min(255) as u8,
            p.priority,
            p.group as u8,
            0,
        ];
        b.extend(auth_bytes(&p.auth));
        b.extend(p.vip.octets());
        return b;
    }
    // Gruppens läge: 40 byte efter typ och längd.
    let mut b = vec![1, 40, 2, op, state_v2(p.state), 4];
    b.extend(p.group.to_be_bytes());
    b.extend(mac);
    b.extend(u32::from(p.priority).to_be_bytes());
    b.extend((u32::from(p.hello) * 1000).to_be_bytes());
    b.extend((u32::from(p.hold) * 1000).to_be_bytes());
    b.extend(p.vip.octets());
    b.extend([0; 12]);
    b.extend([3, 8]);
    b.extend(auth_bytes(&p.auth));
    b
}

/// Tolkar ett paket. Allt som inte stämmer ger `None`.
pub fn decode(b: &[u8]) -> Option<Packet> {
    if b.len() > MAX_PACKET {
        return None;
    }
    if b.len() == 20 && b[0] == 0 {
        return Some(Packet {
            v2: false,
            opcode: opcode(b[1])?,
            state: STATES.into_iter().find(|s| state_v1(*s) == b[2])?,
            hello: b[3].into(),
            hold: b[4].into(),
            priority: b[5],
            group: b[6].into(),
            auth: trimmed(&b[8..16]),
            vip: Ipv4Addr::new(b[16], b[17], b[18], b[19]),
        });
    }
    let mut rest = b;
    let mut group = None;
    let mut auth = Vec::new();
    while let [kind, len, tail @ ..] = rest {
        let value = tail.get(..usize::from(*len))?;
        match (*kind, value.len()) {
            (1, 40) if value[0] == 2 && value[3] == 4 => group = Some(value),
            (3, 8) => auth = trimmed(value),
            _ => return None,
        }
        rest = &tail[usize::from(*len)..];
    }
    if !rest.is_empty() {
        return None;
    }
    let v = group?;
    let word = |i: usize| u32::from_be_bytes([v[i], v[i + 1], v[i + 2], v[i + 3]]);
    Some(Packet {
        v2: true,
        opcode: opcode(v[1])?,
        state: STATES.into_iter().find(|s| state_v2(*s) == v[2])?,
        group: u16::from_be_bytes([v[4], v[5]]),
        priority: u8::try_from(word(12)).ok()?,
        hello: (word(16) / 1000).clamp(0, 255) as u16,
        hold: (word(20) / 1000).clamp(0, 255) as u16,
        vip: Ipv4Addr::new(v[24], v[25], v[26], v[27]),
        auth,
    })
}

// ---------------------------------------------------------------- maskinen

/// Gruppens inställningar, för maskinen.
#[derive(Clone, Debug)]
pub struct Settings {
    pub hello: Duration,
    pub hold: Duration,
    pub preempt: bool,
    pub preempt_delay: Duration,
}

/// En annan router: prioritet och adress. Högst vinner.
pub type Peer = (u8, Ipv4Addr);

/// Vad maskinen vill få gjort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Send(Opcode),
    /// Ta den virtuella adressen.
    Take,
    /// Lämna den.
    Release,
}

#[derive(Debug)]
pub struct Machine {
    pub state: State,
    cfg: Settings,
    /// Egen prioritet just nu och egen adress.
    pub me: Peer,
    pub active: Option<Peer>,
    pub standby: Option<Peer>,
    active_until: Option<Instant>,
    standby_until: Option<Instant>,
    next_hello: Instant,
    /// När `preempt` tidigast får användas.
    preempt_at: Instant,
}

impl Machine {
    pub fn new(cfg: Settings, me: Peer, now: Instant) -> Machine {
        Machine {
            state: State::Initial,
            cfg,
            me,
            active: None,
            standby: None,
            active_until: None,
            standby_until: None,
            next_hello: now,
            preempt_at: now,
        }
    }

    /// Gränssnittet går upp.
    pub fn up(&mut self, now: Instant) {
        if self.state != State::Initial {
            return;
        }
        self.state = State::Listen;
        self.active = None;
        self.standby = None;
        self.active_until = Some(now + self.cfg.hold);
        self.standby_until = Some(now + self.cfg.hold);
        self.next_hello = now;
        self.preempt_at = now + self.cfg.preempt_delay;
    }

    /// Gränssnittet går ner eller tjänsten slutar.
    pub fn down(&mut self) -> Vec<Action> {
        let was = self.state;
        self.state = State::Initial;
        self.active = None;
        self.standby = None;
        if was == State::Active {
            vec![Action::Send(Opcode::Resign), Action::Release]
        } else {
            Vec::new()
        }
    }

    fn set(&mut self, next: State, now: Instant, out: &mut Vec<Action>) {
        if next == self.state {
            return;
        }
        let was = self.state;
        self.state = next;
        if was == State::Active {
            out.push(Action::Release);
        }
        match next {
            State::Speak => {
                self.standby_until = Some(now + self.cfg.hold);
                self.next_hello = now;
            }
            State::Standby => {
                self.standby = Some(self.me);
                self.next_hello = now;
            }
            State::Active => {
                if self.standby == Some(self.me) {
                    self.standby = None;
                }
                self.active = Some(self.me);
                self.active_until = None;
                self.next_hello = now;
                out.push(Action::Take);
            }
            _ => {}
        }
    }

    fn can_preempt(&self, now: Instant) -> bool {
        self.cfg.preempt && now >= self.preempt_at
    }

    /// Tar över: säger till först, så att den aktiva släpper.
    fn coup(&mut self, now: Instant, out: &mut Vec<Action>) {
        out.push(Action::Send(Opcode::Coup));
        self.set(State::Active, now, out);
    }

    /// Ett prövat paket (rätt version, grupp, lösenord och adress) från `from`.
    pub fn receive(&mut self, opcode: Opcode, state: State, from: Peer, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        if self.state == State::Initial {
            return out;
        }
        let higher = from > self.me;
        match (opcode, state) {
            (Opcode::Coup, _) if higher => {
                if self.state == State::Active {
                    self.set(State::Speak, now, &mut out);
                }
                self.active = Some(from);
                self.active_until = Some(now + self.cfg.hold);
            }
            (Opcode::Resign, _) => {
                if self.active.is_some_and(|a| a.1 == from.1) {
                    self.active = None;
                }
                match self.state {
                    State::Standby => self.set(State::Active, now, &mut out),
                    State::Listen => self.set(State::Speak, now, &mut out),
                    _ => self.active_until = Some(now + self.cfg.hold),
                }
            }
            (Opcode::Hello, State::Active) => {
                if self.state == State::Active {
                    // Två aktiva: den högsta får vara kvar.
                    if higher {
                        self.active = Some(from);
                        self.active_until = Some(now + self.cfg.hold);
                        self.set(State::Speak, now, &mut out);
                    } else {
                        out.push(Action::Send(Opcode::Coup));
                        out.push(Action::Send(Opcode::Hello));
                        out.push(Action::Take);
                    }
                } else {
                    self.active = Some(from);
                    self.active_until = Some(now + self.cfg.hold);
                    // Bara prioriteten avgör preempt, inte adressen.
                    if self.me.0 > from.0 && self.can_preempt(now) {
                        self.coup(now, &mut out);
                    }
                }
            }
            (Opcode::Hello, State::Speak | State::Standby) => {
                if state == State::Standby {
                    self.standby = Some(from);
                }
                let competes = matches!(self.state, State::Speak | State::Standby | State::Listen);
                if !competes {
                    // Den aktiva noterar bara vem som står i kö.
                    self.standby = Some(from);
                    return out;
                }
                if higher {
                    self.standby = Some(from);
                    self.standby_until = Some(now + self.cfg.hold);
                    if self.state != State::Listen {
                        self.set(State::Listen, now, &mut out);
                    }
                }
            }
            _ => {}
        }
        out
    }

    /// Körs ofta: tider som gått ut och hello.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        if self.state == State::Initial {
            return out;
        }
        let expired = |t: Option<Instant>| t.is_some_and(|t| now >= t);
        if self.state != State::Active && expired(self.active_until) {
            self.active_until = None;
            self.active = None;
            match self.state {
                State::Listen => self.set(State::Speak, now, &mut out),
                State::Standby => self.set(State::Active, now, &mut out),
                // Väntan i Speak avgör vem som blir standby.
                _ => {}
            }
        }
        if !matches!(self.state, State::Active | State::Standby) && expired(self.standby_until) {
            self.standby_until = None;
            self.standby = None;
            match self.state {
                State::Listen => self.set(State::Speak, now, &mut out),
                State::Speak => {
                    self.set(State::Standby, now, &mut out);
                    if self.active.is_none() {
                        self.set(State::Active, now, &mut out);
                    }
                }
                _ => {}
            }
        }
        // En höjd prioritet (bevakningen) mot en känd aktiv syns först i dess
        // nästa hello.
        if matches!(self.state, State::Speak | State::Standby | State::Active) && now >= self.next_hello {
            self.next_hello = now + self.cfg.hello;
            out.push(Action::Send(Opcode::Hello));
        }
        out
    }
}
