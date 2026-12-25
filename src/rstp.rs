//! Rapid spanning tree (IEEE 802.1D-2004, tidigare 802.1w) som ren
//! tillståndsmaskin: ingen in- och utmatning och ingen egen klocka.
//!
//! Den som äger maskinen ([`Bridge`]) säger när en länk går upp eller ner
//! ([`Bridge::set_link`]), när en BPDU har kommit ([`Bridge::receive`]) och när
//! en sekund har gått ([`Bridge::tick`]). Efter varje anrop står portarnas roll
//! och tillstånd i maskinen, och det som ska skickas eller tömmas hämtas med
//! [`Bridge::take_output`]. Portarna måste ställas om **innan** BPDU:erna
//! skickas: ett medgivande till grannen förutsätter att de egna portarna redan
//! är spärrade. `crate::rstpd` är in- och utmatningen.
//!
//! Maskinerna och namnen följer standardens kapitel 17 (port information, role
//! selection, role transitions, state transition, topology change, protocol
//! migration, bridge detection, transmit). Ett avsteg: en port blir kantport av
//! sig själv bara om den aldrig har hört en BPDU sedan länken kom upp, så att en
//! granne vars tjänst har dött inte tas för en dator.

/// Gruppadressen som BPDU:er skickas till.
pub const GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00];

/// Så länge en port väntar innan den byter mellan RSTP och STP, och innan en
/// tyst port räknas som kantport.
const MIGRATE_TIME: u16 = 3;
/// Flest BPDU:er per port och sekund.
const TX_HOLD: u16 = 6;

/// Bryggidentiteten: prioriteten och adressen.
pub fn bridge_id(priority: u16, mac: [u8; 6]) -> u64 {
    let mut b = [0u8; 8];
    b[..2].copy_from_slice(&priority.to_be_bytes());
    b[2..].copy_from_slice(&mac);
    u64::from_be_bytes(b)
}

/// Adressen i en bryggidentitet.
pub fn mac_of(id: u64) -> [u8; 6] {
    let mut m = [0u8; 6];
    m.copy_from_slice(&id.to_be_bytes()[2..]);
    m
}

/// En prioritetsvektor. Lägre är bättre, fält för fält.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Vector {
    pub root: u64,
    pub cost: u32,
    /// MSTP: regionens rotbrygga. För vanlig RSTP avsändaren själv.
    pub regional: u64,
    /// MSTP: kostnaden inom regionen till den.
    pub int_cost: u32,
    pub bridge: u64,
    pub port: u16,
    pub rx_port: u16,
}

/// Tiderna i hela sekunder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    pub message_age: u16,
    pub max_age: u16,
    pub hello: u16,
    pub forward_delay: u16,
    /// MSTP: hopp som uppgiften får gå till inom regionen (annars 0).
    pub hops: u8,
}

/// Det en BPDU från en brygga i samma MSTP-region säger utöver RSTP. Då är
/// [`Bpdu::cost`] den yttre kostnaden och [`Bpdu::bridge`] avsändaren.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Internal {
    pub regional: u64,
    pub int_cost: u32,
    pub hops: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Configuration BPDU (STP).
    Config,
    /// RST BPDU.
    Rst,
    /// Topology change notification (STP).
    Tcn,
}

pub const FLAG_TC: u8 = 0x01;
pub const FLAG_PROPOSAL: u8 = 0x02;
pub const FLAG_ROLE: u8 = 0x0c;
pub const FLAG_LEARNING: u8 = 0x10;
pub const FLAG_FORWARDING: u8 = 0x20;
pub const FLAG_AGREEMENT: u8 = 0x40;
pub const FLAG_TC_ACK: u8 = 0x80;

const ROLE_ALTERNATE: u8 = 1 << 2;
const ROLE_ROOT: u8 = 2 << 2;
const ROLE_DESIGNATED: u8 = 3 << 2;

/// En BPDU. För [`Kind::Tcn`] betyder bara slaget något.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bpdu {
    pub kind: Kind,
    pub flags: u8,
    pub root: u64,
    pub cost: u32,
    pub bridge: u64,
    pub port: u16,
    pub times: Times,
}

impl Bpdu {
    /// Hela Ethernet-ramen (802.3 med LLC), utfylld till minsta längden.
    pub fn frame(&self, src: [u8; 6]) -> Vec<u8> {
        let mut body = vec![0, 0];
        match self.kind {
            Kind::Tcn => body.extend([0, 0x80]),
            Kind::Config => body.extend([0, 0x00]),
            Kind::Rst => body.extend([2, 0x02]),
        }
        if self.kind != Kind::Tcn {
            body.push(self.flags);
            body.extend(self.root.to_be_bytes());
            body.extend(self.cost.to_be_bytes());
            body.extend(self.bridge.to_be_bytes());
            body.extend(self.port.to_be_bytes());
            let t = self.times;
            for v in [t.message_age, t.max_age, t.hello, t.forward_delay] {
                body.extend(v.saturating_mul(256).to_be_bytes());
            }
        }
        if self.kind == Kind::Rst {
            body.push(0); // Version 1 Length
        }
        let mut f = Vec::with_capacity(60);
        f.extend(GROUP);
        f.extend(src);
        f.extend(((body.len() + 3) as u16).to_be_bytes());
        f.extend([0x42, 0x42, 0x03]);
        f.extend(body);
        f.resize(f.len().max(60), 0);
        f
    }

    /// Tolkar en hel Ethernet-ram. `None` för allt som inte är en giltig BPDU.
    pub fn parse(frame: &[u8]) -> Option<Bpdu> {
        if frame.get(..6)? != GROUP {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]));
        // Längdfältet (inte en ethertype), och LLC-huvudet för spanning tree.
        if len > 1500 || frame.get(14..17)? != [0x42, 0x42, 0x03] {
            return None;
        }
        let b = frame.get(17..14usize.checked_add(len)?)?;
        if b.get(..2)? != [0, 0] {
            return None;
        }
        let (version, typ) = (*b.get(2)?, *b.get(3)?);
        let kind = match typ {
            0x80 => Kind::Tcn,
            0x00 => Kind::Config,
            0x02 if version >= 2 => Kind::Rst,
            _ => return None,
        };
        if kind == Kind::Tcn {
            return Some(Bpdu {
                kind,
                flags: 0,
                root: 0,
                cost: 0,
                bridge: 0,
                port: 0,
                times: Times::default(),
            });
        }
        let need = if kind == Kind::Rst { 36 } else { 35 };
        if b.len() < need {
            return None;
        }
        let u64_at = |i: usize| b[i..i + 8].try_into().ok().map(u64::from_be_bytes);
        let u16_at = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        let times = Times {
            message_age: u16_at(27) / 256,
            max_age: u16_at(29) / 256,
            hello: u16_at(31) / 256,
            forward_delay: u16_at(33) / 256,
            hops: 0,
        };
        if kind == Kind::Config && times.message_age >= times.max_age {
            return None;
        }
        Some(Bpdu {
            kind,
            flags: b[4],
            root: u64_at(5)?,
            cost: u32::from_be_bytes(b[13..17].try_into().ok()?),
            bridge: u64_at(17)?,
            port: u16_at(25),
            times,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    #[default]
    Disabled,
    Root,
    Designated,
    Alternate,
    Backup,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Disabled => "disabled",
            Role::Root => "root",
            Role::Designated => "designated",
            Role::Alternate => "alternate",
            Role::Backup => "backup",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Discarding,
    Learning,
    Forwarding,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Discarding => "discarding",
            State::Learning => "learning",
            State::Forwarding => "forwarding",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BridgeConfig {
    pub mac: [u8; 6],
    pub priority: u16,
    pub hello: u16,
    pub max_age: u16,
    pub forward_delay: u16,
    /// Uppför sig som en STP-brygga (forceVersion 0).
    pub force_stp: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortConfig {
    /// Portnumret, 1 till 4095.
    pub number: u16,
    /// 0 till 240 i steg om 16.
    pub priority: u8,
    pub cost: u32,
}

impl PortConfig {
    fn id(&self) -> u16 {
        (u16::from(self.priority & 0xf0) << 8) | (self.number & 0x0fff)
    }
}

/// Det som ska göras utanför maskinen. Portarna anges med sitt index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    Send(usize, Bpdu),
    /// Glöm MAC-adresserna som porten har lärt sig.
    Flush(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Info {
    Disabled,
    Aged,
    Mine,
    Received,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Migration {
    Checking,
    SelectingStp,
    Sensing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tc {
    Inactive,
    Learning,
    Active,
}

/// En ports variabler, med standardens namn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Port {
    cfg: PortConfig,
    enabled: bool,
    heard: bool,
    oper_edge: bool,
    info: Info,
    migration: Migration,
    tc: Tc,
    role: Role,
    selected_role: Role,
    priority: Vector,
    times: Times,
    designated: Vector,
    designated_times: Times,
    msg: Option<Bpdu>,
    msg_internal: Option<Internal>,
    /// Kom uppgiften i `priority` från en brygga i samma region?
    internal: bool,
    rcvd_info_while: u16,
    rr_while: u16,
    rb_while: u16,
    fd_while: u16,
    tc_while: u16,
    mdelay_while: u16,
    edge_delay_while: u16,
    hello_when: u16,
    tx_count: u16,
    proposing: bool,
    proposed: bool,
    agree: bool,
    agreed: bool,
    sync: bool,
    synced: bool,
    re_root: bool,
    reselect: bool,
    selected: bool,
    updt_info: bool,
    learn: bool,
    forward: bool,
    learning: bool,
    forwarding: bool,
    disputed: bool,
    rcvd_tc: bool,
    rcvd_tc_ack: bool,
    rcvd_tcn: bool,
    tc_prop: bool,
    tc_ack: bool,
    new_info: bool,
    send_rstp: bool,
    rcvd_rstp: bool,
    rcvd_stp: bool,
    fdb_flush: bool,
}

#[derive(Clone, Debug)]
pub struct Bridge {
    cfg: BridgeConfig,
    root: Vector,
    root_times: Times,
    root_port: Option<usize>,
    ports: Vec<Port>,
    out: Vec<Output>,
    /// MSTP: största antalet hopp från regionens rot, 0 för vanlig RSTP.
    max_hops: u8,
}

impl Bridge {
    pub fn new(cfg: BridgeConfig) -> Bridge {
        let mut b = Bridge {
            cfg,
            root: Vector::default(),
            root_times: Times::default(),
            root_port: None,
            ports: Vec::new(),
            out: Vec::new(),
            max_hops: 0,
        };
        b.root = b.own();
        b.root_times = b.own_times();
        b
    }

    fn id(&self) -> u64 {
        bridge_id(self.cfg.priority, self.cfg.mac)
    }

    fn own(&self) -> Vector {
        Vector {
            root: self.id(),
            cost: 0,
            regional: self.id(),
            int_cost: 0,
            bridge: self.id(),
            port: 0,
            rx_port: 0,
        }
    }

    fn own_times(&self) -> Times {
        Times {
            message_age: 0,
            max_age: self.cfg.max_age,
            hello: self.cfg.hello,
            forward_delay: self.cfg.forward_delay,
            hops: self.max_hops,
        }
    }

    /// Gör bryggan till en CIST-brygga i en MSTP-region. Före portarna.
    pub fn set_max_hops(&mut self, hops: u8) {
        self.max_hops = hops;
        self.root_times = self.own_times();
    }

    /// Det porten skickar just nu som designerad: vektorn och tiderna.
    pub fn designated(&self, i: usize) -> (Vector, Times) {
        (self.ports[i].designated, self.ports[i].designated_times)
    }

    /// Rotens vektor, sedd från den här bryggan.
    pub fn root_vector(&self) -> Vector {
        self.root
    }

    pub fn root_port(&self) -> Option<usize> {
        self.root_port
    }

    /// BPDU:n som porten skulle skicka nu (utan att den skickas).
    pub fn current_bpdu(&self, i: usize) -> Bpdu {
        build_bpdu(&self.ports[i])
    }

    /// Lägger till en port (länken nere) och ger dess index.
    pub fn add_port(&mut self, cfg: PortConfig) -> usize {
        let times = self.own_times();
        self.ports.push(Port {
            cfg,
            enabled: false,
            heard: false,
            oper_edge: false,
            info: Info::Aged,
            migration: Migration::Checking,
            tc: Tc::Inactive,
            role: Role::Disabled,
            selected_role: Role::Disabled,
            priority: Vector::default(),
            times,
            designated: Vector::default(),
            designated_times: times,
            msg: None,
            msg_internal: None,
            internal: false,
            rcvd_info_while: 0,
            rr_while: times.forward_delay,
            rb_while: 0,
            fd_while: times.max_age,
            tc_while: 0,
            mdelay_while: MIGRATE_TIME,
            edge_delay_while: MIGRATE_TIME,
            hello_when: 0,
            tx_count: 0,
            proposing: false,
            proposed: false,
            agree: false,
            agreed: false,
            sync: true,
            synced: false,
            re_root: true,
            reselect: true,
            selected: false,
            updt_info: false,
            learn: false,
            forward: false,
            learning: false,
            forwarding: false,
            disputed: false,
            rcvd_tc: false,
            rcvd_tc_ack: false,
            rcvd_tcn: false,
            tc_prop: false,
            tc_ack: false,
            new_info: false,
            send_rstp: !self.cfg.force_stp,
            rcvd_rstp: false,
            rcvd_stp: false,
            fdb_flush: false,
        });
        self.run();
        self.ports.len() - 1
    }

    /// Byter bryggans adress (kärnan tar lägsta portadressen).
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        if self.cfg.mac != mac {
            self.cfg.mac = mac;
            for p in &mut self.ports {
                p.reselect = true;
                p.selected = false;
            }
            self.run();
        }
    }

    /// Länken på port `i` är uppe eller nere.
    pub fn set_link(&mut self, i: usize, up: bool) {
        if self.ports[i].enabled == up {
            return;
        }
        let p = &mut self.ports[i];
        p.enabled = up;
        p.heard = false;
        p.msg = None;
        p.msg_internal = None;
        p.internal = false;
        p.tx_count = 0;
        p.edge_delay_while = MIGRATE_TIME;
        p.mdelay_while = MIGRATE_TIME;
        p.migration = Migration::Checking;
        p.send_rstp = !self.cfg.force_stp;
        self.run();
    }

    /// En BPDU har kommit på port `i`.
    pub fn receive(&mut self, i: usize, bpdu: &Bpdu) {
        self.receive_from(i, bpdu, None);
    }

    /// Som [`Bridge::receive`], med MSTP-fälten när avsändaren är i regionen.
    pub fn receive_from(&mut self, i: usize, bpdu: &Bpdu, internal: Option<Internal>) {
        let p = &mut self.ports[i];
        if !p.enabled {
            return;
        }
        p.heard = true;
        p.oper_edge = false;
        p.edge_delay_while = MIGRATE_TIME;
        if bpdu.kind == Kind::Rst {
            p.rcvd_rstp = true;
        } else {
            p.rcvd_stp = true;
        }
        p.msg = Some(*bpdu);
        p.msg_internal = internal;
        self.run();
    }

    /// En sekund har gått.
    pub fn tick(&mut self) {
        for p in &mut self.ports {
            for t in [
                &mut p.rcvd_info_while,
                &mut p.rr_while,
                &mut p.rb_while,
                &mut p.fd_while,
                &mut p.tc_while,
                &mut p.mdelay_while,
                &mut p.hello_when,
                &mut p.tx_count,
            ] {
                *t = t.saturating_sub(1);
            }
            if p.enabled {
                p.edge_delay_while = p.edge_delay_while.saturating_sub(1);
            }
        }
        self.run();
    }

    pub fn take_output(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.out)
    }

    pub fn state(&self, i: usize) -> State {
        let p = &self.ports[i];
        match (p.forwarding, p.learning) {
            (true, _) => State::Forwarding,
            (false, true) => State::Learning,
            _ => State::Discarding,
        }
    }

    pub fn role(&self, i: usize) -> Role {
        self.ports[i].role
    }

    /// Kantport: ingen annan switch på den.
    pub fn is_edge(&self, i: usize) -> bool {
        self.ports[i].oper_edge
    }

    /// Talar porten STP för att grannen gör det?
    pub fn is_stp(&self, i: usize) -> bool {
        !self.ports[i].send_rstp
    }

    pub fn ports(&self) -> usize {
        self.ports.len()
    }

    pub fn root_id(&self) -> u64 {
        self.root.root
    }

    pub fn is_root(&self) -> bool {
        self.root.root == self.id()
    }

    // ------------------------------------------------------------ maskinerna

    /// Kör alla maskiner tills inget mer händer, och skickar sedan.
    fn run(&mut self) {
        // Ett fel i maskinerna får inte hänga tjänsten, därav taket.
        for _ in 0..200 {
            let before = (self.ports.clone(), self.root, self.root_times);
            for i in 0..self.ports.len() {
                self.migration(i);
                self.bridge_detection(i);
                self.information(i);
            }
            self.role_selection();
            for i in 0..self.ports.len() {
                self.role_transition(i);
                self.state_transition(i);
                self.topology_change(i);
            }
            if before == (self.ports.clone(), self.root, self.root_times) {
                break;
            }
        }
        for i in 0..self.ports.len() {
            self.transmit(i);
        }
    }

    fn migration(&mut self, i: usize) {
        let rstp = !self.cfg.force_stp;
        let p = &mut self.ports[i];
        match p.migration {
            Migration::Checking => {
                if !p.enabled {
                    p.mdelay_while = MIGRATE_TIME;
                } else if p.mdelay_while == 0 {
                    p.migration = Migration::Sensing;
                    p.rcvd_rstp = false;
                    p.rcvd_stp = false;
                }
            }
            Migration::SelectingStp => {
                if p.mdelay_while == 0 || !p.enabled {
                    p.migration = Migration::Sensing;
                    p.rcvd_rstp = false;
                    p.rcvd_stp = false;
                }
            }
            Migration::Sensing => {
                if !p.enabled || (!p.send_rstp && p.rcvd_rstp && rstp) {
                    p.migration = Migration::Checking;
                    p.mdelay_while = MIGRATE_TIME;
                    p.send_rstp = rstp;
                } else if p.send_rstp && p.rcvd_stp {
                    p.migration = Migration::SelectingStp;
                    p.mdelay_while = MIGRATE_TIME;
                    p.send_rstp = false;
                }
            }
        }
    }

    fn bridge_detection(&mut self, i: usize) {
        let p = &mut self.ports[i];
        if !p.enabled {
            p.oper_edge = false;
        } else if !p.oper_edge && !p.heard && p.edge_delay_while == 0 && p.send_rstp && p.proposing {
            p.oper_edge = true;
        }
    }

    /// Port information: det bästa porten har hört, eller det den själv säger.
    fn information(&mut self, i: usize) {
        let p = &mut self.ports[i];
        if !p.enabled {
            if p.info != Info::Disabled {
                p.msg = None;
                p.proposing = false;
                p.proposed = false;
                p.agree = false;
                p.agreed = false;
                p.rcvd_info_while = 0;
                p.info = Info::Disabled;
                p.reselect = true;
                p.selected = false;
            }
            return;
        }
        if p.info == Info::Disabled {
            age(p);
            return;
        }
        if p.selected && p.updt_info {
            p.proposing = false;
            p.proposed = false;
            p.agreed = p.agreed && p.info == Info::Mine && p.designated <= p.priority;
            p.synced = p.synced && p.agreed;
            p.priority = p.designated;
            p.times = p.designated_times;
            p.updt_info = false;
            p.info = Info::Mine;
            p.new_info = true;
            return;
        }
        if p.updt_info {
            return;
        }
        if p.msg.is_none() {
            if p.info == Info::Received && p.rcvd_info_while == 0 {
                age(p);
            }
            return;
        }
        let Some(m) = p.msg.take() else { return };
        set_tc_flags(p, &m);
        if m.kind == Kind::Tcn {
            return;
        }
        let inner = p.msg_internal.take();
        let mut times_in = m.times;
        times_in.hops = inner.map_or(0, |x| x.hops);
        let msg = Vector {
            root: m.root,
            cost: m.cost,
            regional: inner.map_or(m.bridge, |x| x.regional),
            int_cost: inner.map_or(0, |x| x.int_cost),
            bridge: m.bridge,
            port: m.port,
            rx_port: p.cfg.id(),
        };
        let designated = m.kind == Kind::Config || m.flags & FLAG_ROLE == ROLE_DESIGNATED;
        let proposal = m.kind == Kind::Rst && m.flags & FLAG_PROPOSAL != 0;
        // Jämförelsen utan den mottagande porten.
        let key = |v: &Vector| (v.root, v.cost, v.regional, v.int_cost, v.bridge, v.port);
        if designated {
            let same = key(&msg) == key(&p.priority) && times_in == p.times && p.internal == inner.is_some();
            let same_sender = mac_of(msg.bridge) == mac_of(p.priority.bridge)
                && msg.port & 0x0fff == p.priority.port & 0x0fff;
            // Överlägsen information: bättre, eller ändrad från samma avsändare.
            if key(&msg) < key(&p.priority) || (!same && same_sender) || (same && p.info != Info::Received) {
                p.agreed = false;
                p.proposing = false;
                p.proposed |= proposal;
                p.agree = p.agree && p.info == Info::Received && msg <= p.priority;
                p.priority = msg;
                p.times = times_in;
                p.times.hello = p.times.hello.clamp(1, 10);
                p.internal = inner.is_some();
                received_while(p);
                p.info = Info::Received;
                p.reselect = true;
                p.selected = false;
            } else if same {
                p.proposed |= proposal;
                received_while(p);
            } else if m.kind == Kind::Rst && m.flags & FLAG_LEARNING != 0 {
                // En sämre designerad granne som ändå lär sig: den hör oss inte.
                p.disputed = true;
                p.agreed = false;
            }
        } else if key(&msg) >= key(&p.priority) {
            // Medgivande från grannens rot- eller reservport.
            p.agreed = m.flags & FLAG_AGREEMENT != 0 && !self.cfg.force_stp;
            if p.agreed {
                p.proposing = false;
            }
        }
    }

    fn role_selection(&mut self) {
        if !self.ports.iter().any(|p| p.reselect) {
            return;
        }
        for p in &mut self.ports {
            p.reselect = false;
        }
        let own = self.own();
        let mut best = own;
        let mut times = self.own_times();
        let mut root_port = None;
        for (i, p) in self.ports.iter().enumerate() {
            if p.info != Info::Received || mac_of(p.priority.bridge) == self.cfg.mac {
                continue;
            }
            // Inom regionen växer bara den inre kostnaden. En uppgift utifrån
            // gör den här bryggan till regionens ingång.
            let v = if p.internal {
                Vector {
                    int_cost: p.priority.int_cost.saturating_add(p.cfg.cost),
                    ..p.priority
                }
            } else {
                Vector {
                    cost: p.priority.cost.saturating_add(p.cfg.cost),
                    regional: own.regional,
                    int_cost: 0,
                    ..p.priority
                }
            };
            if v < best {
                best = v;
                root_port = Some(i);
                times = if p.internal {
                    Times {
                        hops: p.times.hops.saturating_sub(1),
                        ..p.times
                    }
                } else {
                    Times {
                        message_age: p.times.message_age.saturating_add(1),
                        hops: self.max_hops,
                        ..p.times
                    }
                };
            }
        }
        self.root = best;
        self.root_times = times;
        self.root_port = root_port;
        let id = self.id();
        for (i, p) in self.ports.iter_mut().enumerate() {
            p.designated = Vector {
                root: best.root,
                cost: best.cost,
                regional: best.regional,
                int_cost: best.int_cost,
                bridge: id,
                port: p.cfg.id(),
                rx_port: p.cfg.id(),
            };
            p.designated_times = Times {
                hello: self.cfg.hello,
                ..times
            };
            p.selected_role = match p.info {
                Info::Disabled => Role::Disabled,
                Info::Aged => {
                    p.updt_info = true;
                    Role::Designated
                }
                Info::Mine => {
                    if p.priority != p.designated || p.times != p.designated_times {
                        p.updt_info = true;
                    }
                    Role::Designated
                }
                Info::Received if Some(i) == root_port => {
                    p.updt_info = false;
                    Role::Root
                }
                Info::Received => {
                    let key = |v: &Vector| (v.root, v.cost, v.regional, v.int_cost, v.bridge, v.port);
                    if key(&p.designated) < key(&p.priority) {
                        p.updt_info = true;
                        Role::Designated
                    } else {
                        p.updt_info = false;
                        if mac_of(p.priority.bridge) == self.cfg.mac {
                            Role::Backup
                        } else {
                            Role::Alternate
                        }
                    }
                }
            };
        }
        for p in &mut self.ports {
            p.selected = true;
        }
    }

    fn set_sync_tree(&mut self) {
        for p in &mut self.ports {
            p.sync = true;
        }
    }

    /// Är alla andra portar i fas med det valda trädet?
    fn all_synced(&self, i: usize) -> bool {
        self.ports.iter().enumerate().all(|(j, p)| {
            p.selected && p.role == p.selected_role && (j == i || p.synced || p.role == Role::Root)
        })
    }

    /// Har ingen annan port nyligen varit rotport?
    fn re_rooted(&self, i: usize) -> bool {
        self.ports
            .iter()
            .enumerate()
            .all(|(j, p)| j == i || p.rr_while == 0)
    }

    fn role_transition(&mut self, i: usize) {
        let force_stp = self.cfg.force_stp;
        let p = self.ports[i];
        if !p.selected || p.updt_info {
            return;
        }
        // Standardens forwardDelay: en hello-tid med en RSTP-granne.
        let delay = if p.send_rstp {
            p.designated_times.hello
        } else {
            p.designated_times.forward_delay
        };
        if p.role != p.selected_role {
            let p = &mut self.ports[i];
            p.role = p.selected_role;
            match p.role {
                Role::Disabled | Role::Alternate | Role::Backup => {
                    p.learn = false;
                    p.forward = false;
                }
                Role::Root => p.rr_while = p.designated_times.forward_delay,
                Role::Designated => {}
            }
            return;
        }
        match p.role {
            Role::Disabled | Role::Alternate | Role::Backup => {
                if p.role != Role::Disabled && p.proposed && !p.agree {
                    self.set_sync_tree();
                    self.ports[i].proposed = false;
                } else if p.role != Role::Disabled
                    && ((!p.agree && self.all_synced(i)) || (p.proposed && p.agree))
                {
                    let p = &mut self.ports[i];
                    p.proposed = false;
                    p.agree = true;
                    p.new_info = true;
                } else if !p.learning && !p.forwarding {
                    let p = &mut self.ports[i];
                    p.fd_while = if p.role == Role::Disabled {
                        p.designated_times.max_age
                    } else {
                        delay
                    };
                    p.synced = true;
                    p.rr_while = 0;
                    p.sync = false;
                    p.re_root = false;
                    if p.role == Role::Backup {
                        p.rb_while = 2 * p.designated_times.hello;
                    }
                }
            }
            Role::Root => {
                if p.proposed && !p.agree {
                    self.set_sync_tree();
                    self.ports[i].proposed = false;
                } else if (!p.agree && self.all_synced(i)) || (p.proposed && p.agree) {
                    let p = &mut self.ports[i];
                    p.proposed = false;
                    p.sync = false;
                    p.agree = true;
                    p.new_info = true;
                } else if !p.forward && !p.re_root {
                    for q in &mut self.ports {
                        q.re_root = true;
                    }
                } else if p.re_root && p.forward {
                    self.ports[i].re_root = false;
                } else if p.rr_while != p.designated_times.forward_delay {
                    self.ports[i].rr_while = p.designated_times.forward_delay;
                } else if p.fd_while == 0 || (self.re_rooted(i) && p.rb_while == 0 && !force_stp) {
                    let p = &mut self.ports[i];
                    if !p.learn {
                        p.fd_while = delay;
                        p.learn = true;
                    } else if !p.forward {
                        p.fd_while = 0;
                        p.forward = true;
                    }
                }
            }
            Role::Designated => {
                let p = &mut self.ports[i];
                if !p.forward && !p.agreed && !p.proposing && !p.oper_edge {
                    p.proposing = true;
                    p.edge_delay_while = MIGRATE_TIME;
                    p.new_info = true;
                } else if (!p.learning && !p.forwarding && !p.synced)
                    || (p.agreed && !p.synced)
                    || (p.oper_edge && !p.synced)
                    || (p.sync && p.synced)
                {
                    p.rr_while = 0;
                    p.synced = true;
                    p.sync = false;
                } else if p.rr_while == 0 && p.re_root {
                    p.re_root = false;
                } else if ((p.sync && !p.synced) || (p.re_root && p.rr_while != 0) || p.disputed)
                    && !p.oper_edge
                    && (p.learn || p.forward)
                {
                    p.learn = false;
                    p.forward = false;
                    p.disputed = false;
                    p.fd_while = delay;
                } else if (p.fd_while == 0 || p.agreed || p.oper_edge)
                    && (p.rr_while == 0 || !p.re_root)
                    && !p.sync
                {
                    if !p.learn {
                        p.learn = true;
                        p.fd_while = delay;
                    } else if !p.forward && (p.fd_while == 0 || p.agreed || p.oper_edge) {
                        p.forward = true;
                        p.fd_while = 0;
                        p.agreed = p.send_rstp;
                    }
                }
            }
        }
    }

    fn state_transition(&mut self, i: usize) {
        let p = &mut self.ports[i];
        // Stängningen gäller direkt; öppningen går via lärläget.
        if !p.learn {
            p.learning = false;
            p.forwarding = false;
        } else if !p.forward {
            p.learning = true;
            p.forwarding = false;
        } else {
            p.learning = true;
            p.forwarding = true;
        }
    }

    fn topology_change(&mut self, i: usize) {
        let stp_tc = self.root_times.max_age + self.root_times.forward_delay;
        let p = &mut self.ports[i];
        let active_role = matches!(p.role, Role::Root | Role::Designated);
        let new_tc_while = |p: &mut Port| {
            if p.tc_while == 0 {
                if p.send_rstp {
                    p.tc_while = p.designated_times.hello + 1;
                    p.new_info = true;
                } else {
                    p.tc_while = stp_tc;
                }
            }
        };
        let mut propagate = false;
        match p.tc {
            Tc::Inactive => {
                if p.learn {
                    p.tc = Tc::Learning;
                    p.rcvd_tc = false;
                    p.rcvd_tcn = false;
                    p.rcvd_tc_ack = false;
                    p.tc_prop = false;
                }
            }
            Tc::Learning => {
                if active_role && p.forward && !p.oper_edge {
                    // En ny väg har öppnats: säg till de andra.
                    new_tc_while(p);
                    p.new_info = true;
                    p.tc = Tc::Active;
                    propagate = true;
                } else if !active_role && !(p.learn || p.learning) {
                    flush_and_stop(p);
                } else {
                    p.rcvd_tc = false;
                    p.rcvd_tcn = false;
                    p.rcvd_tc_ack = false;
                    p.tc_prop = false;
                }
            }
            Tc::Active => {
                if !active_role || p.oper_edge {
                    p.tc = Tc::Learning;
                } else if p.rcvd_tcn || p.rcvd_tc {
                    if p.rcvd_tcn {
                        new_tc_while(p);
                    }
                    p.rcvd_tcn = false;
                    p.rcvd_tc = false;
                    if p.role == Role::Designated {
                        p.tc_ack = true;
                    }
                    propagate = true;
                } else if p.tc_prop {
                    new_tc_while(p);
                    p.fdb_flush = true;
                    p.tc_prop = false;
                } else if p.rcvd_tc_ack {
                    p.tc_while = 0;
                    p.rcvd_tc_ack = false;
                }
            }
        }
        if p.fdb_flush {
            p.fdb_flush = false;
            self.out.push(Output::Flush(i));
        }
        if propagate {
            for (j, q) in self.ports.iter_mut().enumerate() {
                if j != i {
                    q.tc_prop = true;
                }
            }
        }
    }

    fn transmit(&mut self, i: usize) {
        let p = &mut self.ports[i];
        if !p.enabled || !p.selected || p.updt_info {
            return;
        }
        if p.hello_when == 0 {
            p.new_info =
                p.new_info || p.role == Role::Designated || (p.role == Role::Root && p.tc_while != 0);
            p.hello_when = self.cfg.hello;
        }
        if !p.new_info || p.tx_count >= TX_HOLD {
            return;
        }
        if !p.send_rstp && !matches!(p.role, Role::Root | Role::Designated) {
            p.new_info = false;
            return;
        }
        let b = build_bpdu(p);
        p.new_info = false;
        p.tc_ack = false;
        p.tx_count += 1;
        self.out.push(Output::Send(i, b));
    }
}

/// BPDU:n för portens nuvarande läge.
fn build_bpdu(p: &Port) -> Bpdu {
    let tc = if p.tc_while != 0 { FLAG_TC } else { 0 };
    let mut b = Bpdu {
        kind: Kind::Config,
        flags: tc,
        root: p.designated.root,
        cost: p.designated.cost,
        bridge: p.designated.bridge,
        port: p.designated.port,
        times: p.designated_times,
    };
    if p.send_rstp {
        b.kind = Kind::Rst;
        b.flags |= match p.role {
            Role::Root => ROLE_ROOT,
            Role::Designated => ROLE_DESIGNATED,
            _ => ROLE_ALTERNATE,
        };
        for (on, flag) in [
            (p.proposing, FLAG_PROPOSAL),
            (p.learning, FLAG_LEARNING),
            (p.forwarding, FLAG_FORWARDING),
            (p.agree, FLAG_AGREEMENT),
        ] {
            if on {
                b.flags |= flag;
            }
        }
    } else if p.role == Role::Root {
        b.kind = Kind::Tcn;
        b.flags = 0;
    } else if p.tc_ack {
        b.flags |= FLAG_TC_ACK;
    }
    b
}

fn age(p: &mut Port) {
    p.info = Info::Aged;
    p.reselect = true;
    p.selected = false;
}

fn received_while(p: &mut Port) {
    let fresh = if p.internal {
        p.times.hops > 0
    } else {
        p.times.message_age < p.times.max_age
    };
    p.rcvd_info_while = if fresh { 3 * p.times.hello } else { 0 };
    // En redan för gammal uppgift ska bort direkt.
    if p.rcvd_info_while == 0 {
        p.rcvd_info_while = 1;
    }
}

fn set_tc_flags(p: &mut Port, m: &Bpdu) {
    if m.kind == Kind::Tcn {
        p.rcvd_tcn = true;
    } else {
        p.rcvd_tc |= m.flags & FLAG_TC != 0;
        p.rcvd_tc_ack |= m.flags & FLAG_TC_ACK != 0;
    }
}

fn flush_and_stop(p: &mut Port) {
    p.tc = Tc::Inactive;
    p.fdb_flush = true;
    p.tc_while = 0;
    p.tc_ack = false;
}

#[cfg(test)]
mod tests;
