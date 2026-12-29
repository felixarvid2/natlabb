//! MSTP (IEEE 802.1Q, tidigare 802.1s): flera spanning tree-instanser över
//! olika VLAN, för Linuxbryggor.
//!
//! Ett gemensamt träd (CIST) räknas av `crate::rstp`, med de två fält som
//! skiljer yttre och inre väg i regionen. Varje instans (MSTI) är en egen
//! [`Bridge`] som bara ser grannar i samma region. På en port mot en annan
//! region, eller mot en switch utan MSTP, följer instanserna CIST.
//!
//! Regionen bestäms av namnet, revisionen och summan över tabellen VLAN till
//! instans ([`digest`]). Kärnans brygga får `mst_enabled`, VLAN:en mappas till
//! instanserna och porttillstånden sätts per instans (netlink, för att
//! `bridge mst` saknas i äldre iproute2).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use serde::{Deserialize, Serialize};

use crate::model::{NodeKind, Topology};
use crate::rstp::{self, Bpdu, Bridge, BridgeConfig, Internal, Kind, PortConfig, Role, State, mac_of};
use crate::validate::{Problem, Severity};

/// Hopp från regionens rot (standardens MaxHops).
pub const MAX_HOPS: u8 = 20;
/// Flest instanser utöver CIST.
pub const MAX_INSTANCES: usize = 16;
/// Nyckeln för regionens summa (802.1Q, "Configuration Digest Signature Key").
const DIGEST_KEY: [u8; 16] = [
    0x13, 0xac, 0x06, 0xa6, 0x2e, 0x47, 0xfd, 0x51, 0xf9, 0x5d, 0x2b, 0xa2, 0x43, 0xcd, 0x03, 0x46,
];

/// Switchens MSTP-inställningar i ritningen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mstp {
    /// Regionens namn. Alla switchar i regionen ska ha samma.
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub revision: u16,
    #[serde(default)]
    pub instances: Vec<Instance>,
}

/// En instans: några VLAN med ett eget träd.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    /// Instansens nummer, 1 till 4094.
    pub id: u16,
    pub vlans: Vec<u16>,
    /// Switchens prioritet i instansen (steg om 4096). Utan: 32768.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
}

impl Mstp {
    /// Fel i inställningarna, som text för valideringen.
    pub fn errors(&self) -> Vec<String> {
        let mut e = Vec::new();
        if !region_ok(&self.region) {
            e.push("regionens namn ska vara 1 till 32 tecken (a-z, 0-9, - _ .)".to_string());
        }
        if self.instances.len() > MAX_INSTANCES {
            e.push(format!("högst {MAX_INSTANCES} instanser"));
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut vlans = std::collections::BTreeSet::new();
        for i in &self.instances {
            if !(1..=4094).contains(&i.id) || !ids.insert(i.id) {
                e.push(format!("instans {} är ogiltig eller finns två gånger", i.id));
            }
            if i.vlans.is_empty() {
                e.push(format!("instans {} har inga VLAN", i.id));
            }
            for v in &i.vlans {
                if !(1..=4094).contains(v) || !vlans.insert(*v) {
                    e.push(format!("VLAN {v} är ogiltigt eller ligger i två instanser"));
                }
            }
            if i.priority
                .is_some_and(|p| !p.is_multiple_of(crate::stp::PRIORITY_STEP) || p > crate::stp::PRIORITY_MAX)
            {
                e.push(format!("instans {}: prioriteten ska vara i steg om 4096", i.id));
            }
        }
        e
    }
}

/// Namnet får stå i ett kommando och en BPDU.
pub fn region_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Det som inte går att kombinera med MSTP.
pub fn check(t: &Topology, out: &mut Vec<Problem>) {
    for n in &t.nodes {
        let Some(m) = &n.switch.mstp else { continue };
        let name = &n.name;
        let mut errors = Vec::new();
        if n.kind == NodeKind::OvsSwitch {
            errors.push(format!(
                "Open vSwitch stöder inte MSTP: byt `{name}` till en Linuxswitch eller stäng av MSTP."
            ));
        } else if n.kind.is_switch() {
            if !(n.switch.stp && n.switch.rstp) {
                errors.push(format!(
                    "MSTP på `{name}` kräver att Spanning tree och RSTP är på."
                ));
            }
            errors.extend(m.errors().iter().map(|e| format!("MSTP på `{name}`: {e}.")));
            if t.links_of(n.id).any(|l| l.mlag.is_some()) {
                errors.push(format!(
                    "MSTP på `{name}` går inte ihop med ett bond mot två switchar (MLAG)."
                ));
            }
        }
        out.extend(errors.into_iter().map(|message| Problem {
            severity: Severity::Error,
            node: Some(n.id),
            link: None,
            message,
        }));
    }
}

// ------------------------------------------------------------ summan

/// MD5 (RFC 1321). För regionens summa och RADIUS-signaturer (`crate::nac`).
pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    const S: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    let mut h: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend((data.len() as u64 * 8).to_le_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (w, b) in m.iter_mut().zip(block.as_chunks::<4>().0) {
            *w = u32::from_le_bytes(*b);
        }
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let k = (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32;
            let f = f.wrapping_add(a).wrapping_add(k).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i / 16][i % 4]));
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 16];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *o = w.to_le_bytes();
    }
    out
}

fn hmac_md5(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let pad = |x: u8| {
        let mut b = [x; 64];
        for (b, k) in b.iter_mut().zip(key) {
            *b ^= k;
        }
        b.to_vec()
    };
    let mut inner = pad(0x36);
    inner.extend(data);
    let mut outer = pad(0x5c);
    outer.extend(md5(&inner));
    md5(&outer)
}

/// Regionens summa över tabellen VLAN 0 till 4095 till instans (802.1Q 13.8).
pub fn digest(instances: &[Instance]) -> [u8; 16] {
    let mut table = [0u8; 8192];
    for i in instances {
        for v in &i.vlans {
            if let Some(slot) = table.get_mut(usize::from(*v) * 2..usize::from(*v) * 2 + 2) {
                slot.copy_from_slice(&i.id.to_be_bytes());
            }
        }
    }
    hmac_md5(&DIGEST_KEY, &table)
}

/// Fältet "MST Configuration Identifier" (51 byte).
pub fn config_id(m: &Mstp) -> [u8; 51] {
    let mut id = [0u8; 51];
    let name = m.region.as_bytes();
    let n = name.len().min(32);
    id[1..1 + n].copy_from_slice(&name[..n]);
    id[33..35].copy_from_slice(&m.revision.to_be_bytes());
    id[35..].copy_from_slice(&digest(&m.instances));
    id
}

// ------------------------------------------------------------ BPDU:n

/// Ett MSTI-meddelande.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MstiMessage {
    pub flags: u8,
    /// Regionens rot för instansen; prioriteten bär instansnumret.
    pub root: u64,
    pub cost: u32,
    /// Översta fyra bitarna av bryggans och portens prioritet.
    pub bridge_priority: u8,
    pub port_priority: u8,
    pub hops: u8,
}

/// En MST BPDU: RST-delen och regionens tillägg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MstBpdu {
    /// Som en RST BPDU: `bridge` är regionens rot (det andra switchar ser).
    pub rst: Bpdu,
    pub config_id: [u8; 51],
    pub int_cost: u32,
    /// Avsändarens identitet i CIST.
    pub bridge: u64,
    pub hops: u8,
    pub mstis: Vec<MstiMessage>,
}

impl MstBpdu {
    pub fn frame(&self, src: [u8; 6]) -> Vec<u8> {
        let r = &self.rst;
        let mut body = vec![0, 0, 3, 0x02, r.flags];
        body.extend(r.root.to_be_bytes());
        body.extend(r.cost.to_be_bytes());
        body.extend(r.bridge.to_be_bytes());
        body.extend(r.port.to_be_bytes());
        let t = r.times;
        for v in [t.message_age, t.max_age, t.hello, t.forward_delay] {
            body.extend(v.saturating_mul(256).to_be_bytes());
        }
        body.push(0);
        body.extend((64 + 16 * self.mstis.len() as u16).to_be_bytes());
        body.extend(self.config_id);
        body.extend(self.int_cost.to_be_bytes());
        body.extend(self.bridge.to_be_bytes());
        body.push(self.hops);
        for m in &self.mstis {
            body.push(m.flags);
            body.extend(m.root.to_be_bytes());
            body.extend(m.cost.to_be_bytes());
            body.extend([m.bridge_priority, m.port_priority, m.hops]);
        }
        let mut f = Vec::with_capacity(body.len() + 17);
        f.extend(rstp::GROUP);
        f.extend(src);
        f.extend(((body.len() + 3) as u16).to_be_bytes());
        f.extend([0x42, 0x42, 0x03]);
        f.extend(body);
        f.resize(f.len().max(60), 0);
        f
    }

    /// Tolkar en MST BPDU (version 3). `None` för annat.
    pub fn parse(frame: &[u8]) -> Option<MstBpdu> {
        let rst = Bpdu::parse(frame)?;
        let len = usize::from(u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]));
        let b = frame.get(17..14usize.checked_add(len)?)?;
        if rst.kind != Kind::Rst || *b.get(2)? < 3 || *b.get(35)? != 0 {
            return None;
        }
        let v3 = usize::from(u16::from_be_bytes([*b.get(36)?, *b.get(37)?]));
        if v3 < 64 || (v3 - 64) % 16 != 0 || (v3 - 64) / 16 > 64 || b.len() < 38 + v3 {
            return None;
        }
        let u64_at = |i: usize| b[i..i + 8].try_into().ok().map(u64::from_be_bytes);
        let u32_at = |i: usize| b[i..i + 4].try_into().ok().map(u32::from_be_bytes);
        let mstis = b[102..38 + v3]
            .as_chunks::<16>()
            .0
            .iter()
            .map(|m| {
                Some(MstiMessage {
                    flags: m[0],
                    root: u64::from_be_bytes(m[1..9].try_into().ok()?),
                    cost: u32::from_be_bytes(m[9..13].try_into().ok()?),
                    bridge_priority: m[13],
                    port_priority: m[14],
                    hops: m[15],
                })
            })
            .collect::<Option<_>>()?;
        Some(MstBpdu {
            rst,
            config_id: b[38..89].try_into().ok()?,
            int_cost: u32_at(89)?,
            bridge: u64_at(93)?,
            hops: b[101],
            mstis,
        })
    }
}

// ------------------------------------------------------------ maskinen

/// Det som ska göras utanför maskinen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// En hel ram med portens adress som avsändare läggs på av [`Frame`].
    Send(usize, Frame),
    Flush(usize),
}

/// Vad som ska skickas; avsändaradressen läggs på vid sändningen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Plain(Bpdu),
    Mst(MstBpdu),
}

impl Frame {
    pub fn bytes(&self, src: [u8; 6]) -> Vec<u8> {
        match self {
            Frame::Plain(b) => b.frame(src),
            Frame::Mst(b) => b.frame(src),
        }
    }
}

struct Msti {
    id: u16,
    priority: u16,
    bridge: Bridge,
}

/// En brygga med MSTP.
pub struct MstBridge {
    config_id: [u8; 51],
    cfg: BridgeConfig,
    cist: Bridge,
    mstis: Vec<Msti>,
    /// Per port: inställningarna, länken och om grannen är utanför regionen.
    ports: Vec<(PortConfig, bool, bool)>,
}

impl MstBridge {
    pub fn new(cfg: BridgeConfig, m: &Mstp) -> MstBridge {
        let mut cist = Bridge::new(cfg);
        cist.set_max_hops(MAX_HOPS);
        let mut mstis: Vec<Msti> = m
            .instances
            .iter()
            .map(|i| {
                let priority = i.priority.unwrap_or(32768);
                Msti {
                    id: i.id,
                    priority,
                    // Instansens "ålder" räknar hopp.
                    bridge: Bridge::new(BridgeConfig {
                        priority: priority | i.id,
                        max_age: u16::from(MAX_HOPS),
                        ..cfg
                    }),
                }
            })
            .collect();
        mstis.sort_by_key(|m| m.id);
        MstBridge {
            config_id: config_id(m),
            cfg,
            cist,
            mstis,
            ports: Vec::new(),
        }
    }

    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.cfg.mac = mac;
        self.cist.set_mac(mac);
        for m in &mut self.mstis {
            m.bridge.set_mac(mac);
        }
    }

    pub fn add_port(&mut self, cfg: PortConfig) -> usize {
        self.ports.push((cfg, false, true));
        for m in &mut self.mstis {
            m.bridge.add_port(cfg);
        }
        self.cist.add_port(cfg)
    }

    pub fn set_link(&mut self, i: usize, up: bool) {
        if self.ports[i].1 != up {
            self.ports[i].1 = up;
            self.ports[i].2 = true;
        }
        self.cist.set_link(i, up);
        self.sync(i);
    }

    /// Instanserna kör bara mot grannar i regionen.
    fn sync(&mut self, i: usize) {
        let (_, up, boundary) = self.ports[i];
        for m in &mut self.mstis {
            m.bridge.set_link(i, up && !boundary);
        }
    }

    /// En mottagen ram på port `i`.
    pub fn receive_frame(&mut self, i: usize, frame: &[u8]) {
        if !self.ports[i].1 {
            return;
        }
        let mst = MstBpdu::parse(frame).filter(|b| b.config_id == self.config_id);
        let Some(b) = mst else {
            // En annan region, RSTP eller STP: porten är på regionens gräns.
            let Some(b) = Bpdu::parse(frame) else { return };
            self.ports[i].2 = true;
            self.sync(i);
            self.cist.receive(i, &b);
            return;
        };
        self.ports[i].2 = false;
        self.sync(i);
        let cist = Bpdu {
            bridge: b.bridge,
            ..b.rst
        };
        self.cist.receive_from(
            i,
            &cist,
            Some(Internal {
                regional: b.rst.bridge,
                int_cost: b.int_cost,
                hops: b.hops,
            }),
        );
        for m in &b.mstis {
            let id = (m.root >> 48) as u16 & 0x0fff;
            let Some(inst) = self.mstis.iter_mut().find(|x| x.id == id) else {
                continue;
            };
            let sender = rstp::bridge_id(u16::from(m.bridge_priority & 0xf0) << 8 | id, mac_of(b.bridge));
            let mut times = b.rst.times;
            times.message_age = u16::from(MAX_HOPS.saturating_sub(m.hops));
            times.max_age = u16::from(MAX_HOPS);
            inst.bridge.receive(
                i,
                &Bpdu {
                    kind: Kind::Rst,
                    flags: m.flags,
                    root: m.root,
                    cost: m.cost,
                    bridge: sender,
                    port: u16::from(m.port_priority & 0xf0) << 8 | (b.rst.port & 0x0fff),
                    times,
                },
            );
        }
    }

    pub fn tick(&mut self) {
        self.cist.tick();
        for m in &mut self.mstis {
            m.bridge.tick();
        }
    }

    /// Det porten skickar nu: en MST BPDU med alla instanser.
    fn compose(&self, i: usize) -> Frame {
        let mut rst = self.cist.current_bpdu(i);
        // En gammal STP-granne får det CIST säger.
        if rst.kind != Kind::Rst {
            return Frame::Plain(rst);
        }
        let (v, t) = self.cist.designated(i);
        let bridge = v.bridge;
        rst.bridge = v.regional;
        rst.times.hops = 0;
        Frame::Mst(MstBpdu {
            rst,
            config_id: self.config_id,
            int_cost: v.int_cost,
            bridge,
            hops: t.hops,
            mstis: self
                .mstis
                .iter()
                .map(|m| {
                    let b = m.bridge.current_bpdu(i);
                    let (v, t) = m.bridge.designated(i);
                    MstiMessage {
                        flags: b.flags,
                        root: v.root,
                        cost: v.cost,
                        bridge_priority: (m.priority >> 8) as u8 & 0xf0,
                        port_priority: self.ports[i].0.priority & 0xf0,
                        hops: MAX_HOPS.saturating_sub(t.message_age.min(255) as u8),
                    }
                })
                .collect(),
        })
    }

    pub fn take_output(&mut self) -> Vec<Output> {
        let mut out = Vec::new();
        let mut send = std::collections::BTreeSet::new();
        let mut stp = Vec::new();
        for o in self.cist.take_output() {
            match o {
                rstp::Output::Send(i, b) if b.kind != Kind::Rst => stp.push((i, b)),
                rstp::Output::Send(i, _) => {
                    send.insert(i);
                }
                rstp::Output::Flush(i) => out.push(Output::Flush(i)),
            }
        }
        for m in &mut self.mstis {
            for o in m.bridge.take_output() {
                match o {
                    rstp::Output::Send(i, _) => {
                        send.insert(i);
                    }
                    rstp::Output::Flush(i) => out.push(Output::Flush(i)),
                }
            }
        }
        out.extend(send.into_iter().map(|i| Output::Send(i, self.compose(i))));
        out.extend(stp.into_iter().map(|(i, b)| Output::Send(i, Frame::Plain(b))));
        out
    }

    pub fn instances(&self) -> Vec<u16> {
        self.mstis.iter().map(|m| m.id).collect()
    }

    /// Är porten på regionens gräns (eller utan granne i regionen)?
    pub fn is_boundary(&self, i: usize) -> bool {
        self.ports[i].2
    }

    /// Portens tillstånd i instansen (0 = CIST).
    pub fn state(&self, i: usize, msti: u16) -> State {
        match self.mstis.iter().find(|m| m.id == msti) {
            Some(m) if !self.ports[i].2 => m.bridge.state(i),
            _ => self.cist.state(i),
        }
    }

    /// Rollens namn i instansen. På gränsen följer den CIST, och CIST:s
    /// rotport heter då "master".
    pub fn role_name(&self, i: usize, msti: u16) -> &'static str {
        match self.mstis.iter().find(|m| m.id == msti) {
            Some(m) if !self.ports[i].2 => m.bridge.role(i).name(),
            Some(_) if self.cist.role(i) == Role::Root => "master",
            _ => self.cist.role(i).name(),
        }
    }

    pub fn cist(&self) -> &Bridge {
        &self.cist
    }

    /// Instansens rotbrygga, och om det är den här.
    pub fn msti_root(&self, msti: u16) -> Option<(u64, bool)> {
        let m = self.mstis.iter().find(|m| m.id == msti)?;
        Some((m.bridge.root_id(), m.bridge.is_root()))
    }
}

// ------------------------------------------------------------ tjänstens maskin

/// Maskinen i `natlabb rstpd`: RSTP eller MSTP.
pub enum Engine {
    Rstp(Box<Bridge>),
    Mst(Box<MstBridge>),
}

impl Engine {
    /// Den gemensamma bryggan: CIST i MSTP.
    pub fn cist(&self) -> &Bridge {
        match self {
            Engine::Rstp(b) => b,
            Engine::Mst(b) => &b.cist,
        }
    }

    pub fn set_mac(&mut self, mac: [u8; 6]) {
        match self {
            Engine::Rstp(b) => b.set_mac(mac),
            Engine::Mst(b) => b.set_mac(mac),
        }
    }

    pub fn add_port(&mut self, cfg: PortConfig) {
        match self {
            Engine::Rstp(b) => {
                b.add_port(cfg);
            }
            Engine::Mst(b) => {
                b.add_port(cfg);
            }
        }
    }

    pub fn set_link(&mut self, i: usize, up: bool) {
        match self {
            Engine::Rstp(b) => b.set_link(i, up),
            Engine::Mst(b) => b.set_link(i, up),
        }
    }

    pub fn receive_frame(&mut self, i: usize, frame: &[u8]) {
        match self {
            Engine::Rstp(b) => {
                if let Some(x) = Bpdu::parse(frame) {
                    b.receive(i, &x);
                }
            }
            Engine::Mst(b) => b.receive_frame(i, frame),
        }
    }

    pub fn tick(&mut self) {
        match self {
            Engine::Rstp(b) => b.tick(),
            Engine::Mst(b) => b.tick(),
        }
    }

    pub fn take_output(&mut self) -> Vec<Output> {
        match self {
            Engine::Rstp(b) => b
                .take_output()
                .into_iter()
                .map(|o| match o {
                    rstp::Output::Send(i, x) => Output::Send(i, Frame::Plain(x)),
                    rstp::Output::Flush(i) => Output::Flush(i),
                })
                .collect(),
            Engine::Mst(b) => b.take_output(),
        }
    }

    /// Vidarebefordrar porten i något träd? Då får den ta emot ramar, och
    /// kärnans tillstånd per instans spärrar resten.
    pub fn forwarding(&self, i: usize) -> bool {
        match self {
            Engine::Rstp(b) => b.state(i) == State::Forwarding,
            Engine::Mst(b) => std::iter::once(0)
                .chain(b.instances())
                .any(|m| b.state(i, m) == State::Forwarding),
        }
    }
}

// ------------------------------------------------------------ kärnan

const NESTED: u16 = 0x8000;
const RTM_NEWLINK: u16 = 16;
const RTM_SETLINK: u16 = 19;
const RTM_NEWVLAN: u16 = 112;
const AF_BRIDGE: u8 = 7;
const IFLA_LINKINFO: u16 = 18;
const IFLA_AF_SPEC: u16 = 26;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_BR_MULTI_BOOLOPT: u16 = 46;
const BR_BOOLOPT_MST_ENABLE: u32 = 2;
const IFLA_BRIDGE_MST: u16 = 6;
const IFLA_BRIDGE_MST_ENTRY: u16 = 1;
const IFLA_BRIDGE_MST_ENTRY_MSTI: u16 = 1;
const IFLA_BRIDGE_MST_ENTRY_STATE: u16 = 2;
const BRIDGE_VLANDB_GLOBAL_OPTIONS: u16 = 2;
const BRIDGE_VLANDB_GOPTS_ID: u16 = 1;
const BRIDGE_VLANDB_GOPTS_MSTI: u16 = 18;

fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
    let len = 4 + data.len();
    let mut a = Vec::with_capacity(len.next_multiple_of(4));
    a.extend((len as u16).to_ne_bytes());
    a.extend(kind.to_ne_bytes());
    a.extend(data);
    a.resize(len.next_multiple_of(4), 0);
    a
}

fn nest(kind: u16, parts: &[Vec<u8>]) -> Vec<u8> {
    attr(kind | NESTED, &parts.concat())
}

fn ifinfomsg(family: u8, index: u32) -> Vec<u8> {
    let mut m = vec![family, 0, 0, 0];
    m.extend(index.to_ne_bytes());
    m.extend([0u8; 8]);
    m
}

fn enable_message(bridge: u32) -> Vec<u8> {
    let bit = 1u32 << BR_BOOLOPT_MST_ENABLE;
    let opt = [bit.to_ne_bytes(), bit.to_ne_bytes()].concat();
    let mut m = ifinfomsg(0, bridge);
    m.extend(nest(
        IFLA_LINKINFO,
        &[
            attr(IFLA_INFO_KIND, b"bridge\0"),
            nest(IFLA_INFO_DATA, &[attr(IFLA_BR_MULTI_BOOLOPT, &opt)]),
        ],
    ));
    m
}

fn map_message(bridge: u32, vlan: u16, msti: u16) -> Vec<u8> {
    let mut m = vec![AF_BRIDGE, 0, 0, 0];
    m.extend(bridge.to_ne_bytes());
    m.extend(nest(
        BRIDGE_VLANDB_GLOBAL_OPTIONS,
        &[
            attr(BRIDGE_VLANDB_GOPTS_ID, &vlan.to_ne_bytes()),
            attr(BRIDGE_VLANDB_GOPTS_MSTI, &msti.to_ne_bytes()),
        ],
    ));
    m
}

fn state_message(port: u32, msti: u16, state: State) -> Vec<u8> {
    // Kärnans nummer: 2 lär sig, 3 vidarebefordrar, 4 spärrar.
    let n: u8 = match state {
        State::Discarding => 4,
        State::Learning => 2,
        State::Forwarding => 3,
    };
    let mut m = ifinfomsg(AF_BRIDGE, port);
    m.extend(nest(
        IFLA_AF_SPEC,
        &[nest(
            IFLA_BRIDGE_MST,
            &[nest(
                IFLA_BRIDGE_MST_ENTRY,
                &[
                    attr(IFLA_BRIDGE_MST_ENTRY_MSTI, &msti.to_ne_bytes()),
                    attr(IFLA_BRIDGE_MST_ENTRY_STATE, &[n]),
                ],
            )],
        )],
    ));
    m
}

/// Skickar en begäran till kärnan och väntar på svaret.
fn request(kind: u16, body: &[u8]) -> io::Result<()> {
    // SAFETY: vanliga socket-anrop med giltiga buffertar och längder.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut m = Vec::with_capacity(16 + body.len());
        m.extend((16 + body.len() as u32).to_ne_bytes());
        m.extend(kind.to_ne_bytes());
        m.extend(((libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes());
        m.extend([0u8; 8]);
        m.extend(body);
        if libc::send(fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u8; 4096];
        let n = libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0);
        if n < 20 {
            return Err(io::Error::last_os_error());
        }
        let error = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
        match error {
            0 => Ok(()),
            e => Err(io::Error::from_raw_os_error(-e)),
        }
    }
}

/// Slår på MST på en brygga som ännu inte har VLAN på några portar.
pub fn enable(bridge: u32) -> io::Result<()> {
    request(RTM_NEWLINK, &enable_message(bridge))
}

/// Lägger VLAN:et i instansen. Fel när ingen port har VLAN:et.
pub fn map_vlan(bridge: u32, vlan: u16, msti: u16) -> io::Result<()> {
    request(RTM_NEWVLAN, &map_message(bridge, vlan, msti))
}

/// Portens tillstånd i instansen.
pub fn set_state(port: u32, msti: u16, state: State) -> io::Result<()> {
    request(RTM_SETLINK, &state_message(port, msti, state))
}

#[cfg(test)]
mod tests;
