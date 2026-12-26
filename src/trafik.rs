//! Trafikgenerator: webb, samtal, video, nedladdningar, DNS och
//! säkerhetskopiering samtidigt mellan labbets enheter, så att QoS, kablarnas
//! egenskaper och omdirigeringar syns i mätvärden.
//!
//! Det är ett mät- och undervisningsverktyg, inte ett belastnings- eller
//! angreppsverktyg: bara vanliga TCP- och UDP-uttag, mål väljs alltid bland
//! ritningens enheter (aldrig en fri adress), UDP besvaras bara den som först
//! öppnat en TCP-anslutning, och antal strömmar och sammanlagd takt har hårda
//! gränser.
//!
//! `natlabb trafik-svar` (mottagaren) och `natlabb trafik-klient` (generatorn)
//! körs i enheternas namnrymder som användaren nobody, se [`agent`]. De får
//! sina inställningar som en rad JSON på stdin, slutar själva efter
//! tidsgränsen och när stdin stängs eller namnrymden tas bort. [`run`] delar ut
//! strömmarna, startar processerna och räknar ihop svaren.

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, NodeKind, ServiceKind, Topology};

pub mod agent;
pub mod metrics;
pub mod profile;
pub mod run;

/// Underkommandona i `natlabb`.
pub const SERVER_COMMAND: &str = "trafik-svar";
pub const CLIENT_COMMAND: &str = "trafik-klient";

/// Flest strömmar i ett labb.
pub const STREAMS_MAX: usize = 24;
/// Högsta takt för en ström och för alla tillsammans (kbit/s).
pub const STREAM_KBIT_MAX: u32 = 200_000;
pub const TOTAL_KBIT_MAX: u32 = 500_000;
pub const SECONDS_MIN: u32 = 3;
pub const SECONDS_MAX: u32 = 3600;
pub const SECONDS_DEFAULT: u32 = 60;
/// Portarna mottagaren får lyssna på.
pub const PORT_MIN: u16 = 47020;
pub const PORT_MAX: u16 = 47999;
/// Nyttolastens storlek för egna UDP-strömmar.
pub const SIZE_MIN: u16 = 64;
pub const SIZE_MAX: u16 = 1400;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Webb,
    Samtal,
    Video,
    Nedladdning,
    Dns,
    Sakerhetskopia,
    Eget,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::Webb,
        Kind::Samtal,
        Kind::Video,
        Kind::Nedladdning,
        Kind::Dns,
        Kind::Sakerhetskopia,
        Kind::Eget,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Webb => "webb",
            Kind::Samtal => "samtal",
            Kind::Video => "video",
            Kind::Nedladdning => "nedladdning",
            Kind::Dns => "DNS",
            Kind::Sakerhetskopia => "säkerhetskopia",
            Kind::Eget => "eget",
        }
    }

    /// Mottagarens port (0 för DNS, som går till DNS-serverns).
    pub fn default_port(self) -> u16 {
        match self {
            Kind::Webb => 47020,
            Kind::Samtal => 47021,
            Kind::Video => 47022,
            Kind::Nedladdning => 47023,
            Kind::Sakerhetskopia => 47024,
            Kind::Eget => 47030,
            Kind::Dns => 0,
        }
    }

    /// DSCP-märkningen: EF för samtal, AF41 för video, CS1 för säkerhetskopior.
    pub fn default_dscp(self) -> u8 {
        match self {
            Kind::Samtal => 46,
            Kind::Video => 34,
            Kind::Sakerhetskopia => 8,
            _ => 0,
        }
    }

    pub fn default_proto(self) -> Proto {
        match self {
            Kind::Samtal | Kind::Video | Kind::Dns | Kind::Eget => Proto::Udp,
            _ => Proto::Tcp,
        }
    }

    /// Takten (eller taket) när strömmen inte anger någon (kbit/s).
    pub fn default_kbit(self) -> u32 {
        match self {
            Kind::Webb => 5_000,
            // G.711: 64 kbit/s tal i 20 ms-paket med RTP-huvud.
            Kind::Samtal => 69,
            Kind::Video => 4_000,
            Kind::Nedladdning | Kind::Sakerhetskopia => 100_000,
            Kind::Dns => 10,
            Kind::Eget => 1_000,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Intensity {
    Lag,
    #[default]
    Normal,
    Hog,
}

impl Intensity {
    pub const ALL: [Intensity; 3] = [Intensity::Lag, Intensity::Normal, Intensity::Hog];

    pub fn label(self) -> &'static str {
        match self {
            Intensity::Lag => "låg",
            Intensity::Normal => "normal",
            Intensity::Hog => "hög",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Kontor,
    Skola,
    Hemma,
    #[default]
    Eget,
}

impl Profile {
    pub const ALL: [Profile; 4] = [Profile::Kontor, Profile::Skola, Profile::Hemma, Profile::Eget];

    pub fn label(self) -> &'static str {
        match self {
            Profile::Kontor => "Kontor",
            Profile::Skola => "Skola",
            Profile::Hemma => "Hemma",
            Profile::Eget => "Eget",
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Profile::Kontor => "kontor",
            Profile::Skola => "skola",
            Profile::Hemma => "hemma",
            Profile::Eget => "eget",
        }
    }
}

fn yes() -> bool {
    true
}
fn is_true(v: &bool) -> bool {
    *v
}
fn zero32(v: &u32) -> bool {
    *v == 0
}
fn zero16(v: &u16) -> bool {
    *v == 0
}
fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// En ström. `from` börjar (hämtar, ringer, frågar) och `to` svarar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    pub name: String,
    #[serde(default)]
    pub kind: Kind,
    pub from: NodeId,
    pub to: NodeId,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Takt eller tak i kbit/s. 0 = slagets standard.
    #[serde(default, skip_serializing_if = "zero32")]
    pub kbit: u32,
    /// Bara för video och eget. Utan: slagets standard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<Proto>,
    /// Bara för eget. 0 = standard.
    #[serde(default, skip_serializing_if = "zero16")]
    pub port: u16,
    /// Bara för eget med UDP: nyttolastens storlek. 0 = 512.
    #[serde(default, skip_serializing_if = "zero16")]
    pub size: u16,
    /// Bara för eget: DSCP-märkningen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
}

impl Stream {
    pub fn new(name: impl Into<String>, kind: Kind, from: NodeId, to: NodeId) -> Stream {
        Stream {
            name: name.into(),
            kind,
            from,
            to,
            enabled: true,
            kbit: 0,
            proto: None,
            port: 0,
            size: 0,
            dscp: None,
        }
    }

    pub fn wanted_kbit(&self) -> u32 {
        match self.kind {
            Kind::Samtal | Kind::Dns => self.kind.default_kbit(),
            _ if self.kbit == 0 => self.kind.default_kbit(),
            _ => self.kbit,
        }
    }

    pub fn protocol(&self) -> Proto {
        match self.kind {
            Kind::Video | Kind::Eget => self.proto.unwrap_or(self.kind.default_proto()),
            k => k.default_proto(),
        }
    }

    pub fn marking(&self) -> u8 {
        match self.kind {
            Kind::Eget => self.dscp.unwrap_or(0),
            k => k.default_dscp(),
        }
    }

    pub fn listen_port(&self) -> u16 {
        match self.kind {
            Kind::Eget if self.port != 0 => self.port,
            k => k.default_port(),
        }
    }
}

/// Trafiken i ett labb.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    #[serde(default, skip_serializing_if = "is_default")]
    pub profile: Profile,
    #[serde(default, skip_serializing_if = "is_default")]
    pub intensity: Intensity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<Stream>,
}

impl Traffic {
    pub fn is_empty(&self) -> bool {
        *self == Traffic::default()
    }
}

/// Kan enheten börja en ström? Det krävs en egen namnrymd.
pub fn source_ok(n: &Node) -> bool {
    n.netns().is_some()
}

/// Webb- eller lastbalanseringstjänstens port på enheten.
pub fn web_port(n: &Node) -> Option<u16> {
    n.ns.services
        .iter()
        .find(|s| matches!(s.kind, ServiceKind::Web | ServiceKind::Balancer))
        .map(|s| if s.port == 0 { s.kind.port() } else { s.port })
}

/// DNS-serverns port på enheten.
pub fn dns_port(n: &Node) -> Option<u16> {
    n.ns.services
        .iter()
        .find(|s| s.kind == ServiceKind::Dns)
        .map(|s| if s.port == 0 { s.kind.port() } else { s.port })
}

/// Varför strömmen inte går att köra enligt ritningen.
pub fn stream_problem(t: &Topology, s: &Stream) -> Option<String> {
    let (Some(from), Some(to)) = (t.node(s.from), t.node(s.to)) else {
        return Some("enheten finns inte längre".into());
    };
    if from.id == to.id {
        return Some("välj två olika enheter".into());
    }
    if !source_ok(from) {
        return Some(if from.kind == NodeKind::Vm {
            format!(
                "{} är en virtuell maskin och kan bara ta emot webb och DNS, inte skicka",
                from.name
            )
        } else {
            format!(
                "{} kan inte skicka: välj en dator, router, värd, tjänst eller container",
                from.name
            )
        });
    }
    match s.kind {
        // En VM får sin adress ur ritningen och behöver en riktig tjänst.
        Kind::Webb if to.kind == NodeKind::Vm => {}
        Kind::Dns if to.kind == NodeKind::Vm => {}
        Kind::Dns if dns_port(to).is_none() => {
            return Some(format!("{} har ingen DNS-server", to.name));
        }
        _ if to.netns().is_none() => {
            return Some(if to.kind == NodeKind::Vm {
                format!(
                    "{} är en virtuell maskin och kan bara ta emot webb och DNS",
                    to.name
                )
            } else {
                format!(
                    "{} kan inte ta emot: välj en dator, router, värd, tjänst eller container",
                    to.name
                )
            });
        }
        _ => {}
    }
    if s.kbit > STREAM_KBIT_MAX {
        return Some("takten får vara högst 200 Mbit/s".into());
    }
    if s.kind == Kind::Eget {
        if s.port != 0 && !(PORT_MIN..=PORT_MAX).contains(&s.port) {
            return Some(format!("porten ska vara {PORT_MIN} till {PORT_MAX}"));
        }
        if s.size != 0 && !(SIZE_MIN..=SIZE_MAX).contains(&s.size) {
            return Some(format!("paketstorleken ska vara {SIZE_MIN} till {SIZE_MAX} byte"));
        }
        if s.dscp.is_some_and(|d| d > 63) {
            return Some("DSCP ska vara 0 till 63".into());
        }
    }
    None
}

/// Fel i hela trafikuppsättningen: gränserna och varje påslagen ström.
pub fn problems(t: &Topology) -> Vec<String> {
    let mut out = Vec::new();
    let streams = &t.traffic.streams;
    if streams.len() > STREAMS_MAX {
        out.push(format!("Trafik: högst {STREAMS_MAX} strömmar."));
    }
    let total: u64 = streams
        .iter()
        .filter(|s| s.enabled)
        .map(|s| u64::from(s.wanted_kbit()))
        .sum();
    if total > u64::from(TOTAL_KBIT_MAX) {
        out.push("Trafik: strömmarnas sammanlagda takt får vara högst 500 Mbit/s.".into());
    }
    for (i, s) in streams.iter().enumerate() {
        if s.name.trim().is_empty() {
            out.push("Trafik: en ström saknar namn.".into());
        }
        if streams[..i].iter().any(|o| o.name == s.name) {
            out.push(format!("Trafik: två strömmar heter {}.", s.name));
        }
        if s.enabled
            && let Some(p) = stream_problem(t, s)
        {
            out.push(format!("Trafik, {}: {p}.", s.name));
        }
    }
    out
}

#[cfg(test)]
mod tests;
