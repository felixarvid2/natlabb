//! IoT-nät med MQTT: en mäklare (mosquitto), sensorer och styrdon som pratar
//! med den på riktigt, och regler som körs hos mäklaren.
//!
//! - Mäklaren är en tjänst av slaget `Mqtt` på en dator ([`broker`]).
//! - Sensorer och styrdon är datorer med `ns.iot` ([`device`]), som IP-
//!   telefonerna.
//! - Klienten är programmets egen ([`mqtt`]) och körs av underkommandot
//!   `natlabb iot-agent` ([`agent`]).
//! - Läget (vem som är uppe, värden, meddelanden) läser [`state`] ur
//!   regelmotorns logg. Fönstret IoT, `natlabb iot` och AI-klienten använder
//!   samma funktioner.

pub mod agent;
pub mod broker;
pub mod device;
pub mod mqtt;
pub mod state;

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Account, FirewallProto, LinkId, Node, NodeId, NodeKind, Service, ServiceKind, Topology};

/// Portarna utan och med TLS.
pub const PORT: u16 = 1883;
pub const TLS_PORT: u16 = 8883;
/// Regelmotorns egen användare i mäklaren.
pub const ENGINE_USER: &str = "natlabb-motor";
/// Sekunder mellan sensorns mätningar när inget annat är valt.
pub const INTERVAL_DEFAULT: u32 = 5;
pub const INTERVAL_MAX: u32 = 3600;

/// Vad en IoT-enhet är: en sensor eller ett styrdon.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum IotKind {
    #[default]
    Temperatur,
    Fukt,
    Rorelse,
    Effekt,
    Lampa,
    Flakt,
    Las,
    Ventil,
}

impl IotKind {
    pub const SENSORS: [IotKind; 4] = [
        IotKind::Temperatur,
        IotKind::Fukt,
        IotKind::Rorelse,
        IotKind::Effekt,
    ];
    pub const ACTUATORS: [IotKind; 4] = [IotKind::Lampa, IotKind::Flakt, IotKind::Las, IotKind::Ventil];

    pub fn is_sensor(self) -> bool {
        Self::SENSORS.contains(&self)
    }

    pub fn label(self) -> &'static str {
        match self {
            IotKind::Temperatur => "Temperatur",
            IotKind::Fukt => "Luftfuktighet",
            IotKind::Rorelse => "Rörelse",
            IotKind::Effekt => "Effekt",
            IotKind::Lampa => "Lampa",
            IotKind::Flakt => "Fläkt",
            IotKind::Las => "Lås",
            IotKind::Ventil => "Ventil",
        }
    }

    /// Fältet i JSON-meddelandet (styrdonens läge heter `lage`).
    pub fn field(self) -> &'static str {
        match self {
            IotKind::Temperatur => "temperatur",
            IotKind::Fukt => "fukt",
            IotKind::Rorelse => "rorelse",
            IotKind::Effekt => "effekt",
            _ => "lage",
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            IotKind::Temperatur => "°C",
            IotKind::Fukt => "%",
            IotKind::Effekt => "W",
            _ => "",
        }
    }

    /// Kommandona ett styrdon förstår: (av/stängt först, på/öppet sedan).
    pub fn commands(self) -> [&'static str; 2] {
        match self {
            IotKind::Lampa | IotKind::Flakt => ["off", "on"],
            IotKind::Las => ["lock", "unlock"],
            IotKind::Ventil => ["close", "open"],
            _ => ["", ""],
        }
    }

    /// Kommandots text på knappen.
    pub fn command_label(command: &str) -> &'static str {
        match command {
            "on" => "På",
            "off" => "Av",
            "lock" => "Lås",
            "unlock" => "Lås upp",
            "open" => "Öppna",
            "close" => "Stäng",
            _ => "Okänt",
        }
    }

    /// Värdet som det visas i fönstret. `None`: som det är, till exempel ett mätvärde.
    pub fn value_label(self, value: &str) -> Option<&'static str> {
        Some(match (self, value) {
            (IotKind::Rorelse, "0" | "0.0") => "Ingen rörelse",
            (IotKind::Rorelse, "1" | "1.0") => "Rörelse",
            (_, "on") => "På",
            (_, "off") => "Av",
            (_, "locked") => "Låst",
            (_, "unlocked") => "Olåst",
            (_, "open") => "Öppen",
            (_, "closed") => "Stängd",
            _ => return None,
        })
    }

    /// Läget efter kommandot, `None` om styrdonet inte förstår det.
    pub fn state_after(self, command: &str) -> Option<&'static str> {
        Some(match (self, command) {
            (IotKind::Lampa | IotKind::Flakt, "on") => "on",
            (IotKind::Lampa | IotKind::Flakt, "off") => "off",
            (IotKind::Las, "lock") => "locked",
            (IotKind::Las, "unlock") => "unlocked",
            (IotKind::Ventil, "open") => "open",
            (IotKind::Ventil, "close") => "closed",
            _ => return None,
        })
    }

    pub fn from_word(s: &str) -> Option<IotKind> {
        let s = s.trim().to_ascii_lowercase();
        Self::SENSORS.into_iter().chain(Self::ACTUATORS).find(|k| {
            serde_json::to_value(k)
                .ok()
                .and_then(|v| v.as_str().map(|x| x == s))
                == Some(true)
        })
    }
}

/// En sensors eller ett styrdons inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct IotConfig {
    #[serde(default)]
    pub kind: IotKind,
    /// Mäklaren: enhetens namn eller dess IPv4-adress. Tom = ritningens mäklare.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub broker: String,
    /// Användaren hos mäklaren. Tom = anonym.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// Lösenordet. Tomt = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Grundämnet. Tomt = `iot/<enhetens namn>`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub topic: String,
    /// Sekunder mellan sensorns mätningar. 0 = 5.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interval: u32,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// Vilka ämnen en användare får läsa och skriva.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum MqttAccess {
    #[default]
    ReadWrite,
    Read,
    Write,
}

impl MqttAccess {
    pub const ALL: [MqttAccess; 3] = [MqttAccess::ReadWrite, MqttAccess::Read, MqttAccess::Write];

    pub fn word(self) -> &'static str {
        match self {
            MqttAccess::ReadWrite => "readwrite",
            MqttAccess::Read => "read",
            MqttAccess::Write => "write",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            MqttAccess::ReadWrite => "läsa och skriva",
            MqttAccess::Read => "läsa",
            MqttAccess::Write => "skriva",
        }
    }
}

/// En rad i mäklarens ACL.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct MqttAcl {
    /// Användaren. Tom = anonyma anslutningar.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// Ämnet, med `+` och `#`.
    #[serde(default)]
    pub topic: String,
    #[serde(default)]
    pub access: MqttAccess,
}

/// Villkorets jämförelse.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleOp {
    #[default]
    Over,
    Under,
    Lika,
}

impl RuleOp {
    pub const ALL: [RuleOp; 3] = [RuleOp::Over, RuleOp::Under, RuleOp::Lika];

    pub fn label(self) -> &'static str {
        match self {
            RuleOp::Over => ">",
            RuleOp::Under => "<",
            RuleOp::Lika => "=",
        }
    }
}

/// "När `sensorns fält` > `värde`, skicka `kommando` till `styrdonet`."
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct MqttRule {
    /// Sensorns namn.
    #[serde(default)]
    pub sensor: String,
    #[serde(default)]
    pub op: RuleOp,
    /// Ett tal, eller en text med `=`.
    #[serde(default)]
    pub value: String,
    /// Styrdonets namn.
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub command: String,
}

/// Lösenordet, eller standardlösenordet när fältet är tomt.
pub fn password_or_default(s: &str) -> &str {
    if s.is_empty() { "natlabb" } else { s }
}

/// Ett användarnamn som går att skriva i mäklarens filer.
pub fn user_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s != ENGINE_USER
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn password_ok(s: &str) -> bool {
    s.len() <= 64 && !s.chars().any(char::is_control)
}

/// Ett ämne (utan jokertecken om `filter` är falskt).
pub fn topic_ok(s: &str, filter: bool) -> bool {
    let levels: Vec<&str> = s.split('/').collect();
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('$')
        && levels.iter().enumerate().all(|(i, l)| {
            let wild = filter && (*l == "+" || (*l == "#" && i + 1 == levels.len()));
            wild || (!l.is_empty()
                && l.chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
        })
}

/// Enhetens namn som en nivå i ett ämne.
fn level(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "enhet".into() } else { s }
}

pub fn config_of(n: &Node) -> Option<&IotConfig> {
    n.ns.iot.as_ref()
}

pub fn broker_service(n: &Node) -> Option<(usize, &Service)> {
    n.ns.services
        .iter()
        .enumerate()
        .find(|(_, s)| s.kind == ServiceKind::Mqtt)
}

/// Finns det någon enhet eller mäklare i ritningen?
pub fn used(t: &Topology) -> bool {
    t.nodes
        .iter()
        .any(|n| n.ns.iot.is_some() || broker_service(n).is_some())
}

/// Grundämnet för enheten.
pub fn base_topic(n: &Node) -> String {
    match config_of(n) {
        Some(c) if topic_ok(c.topic.trim_end_matches('/'), false) => {
            c.topic.trim_end_matches('/').to_string()
        }
        _ => format!("iot/{}", level(&n.name)),
    }
}

/// Ämnet för sensorns mätningar, styrdonets läge, dess kommandon och om enheten är uppe.
pub fn data_topic(n: &Node) -> String {
    let sensor = config_of(n).is_some_and(|c| c.kind.is_sensor());
    format!("{}/{}", base_topic(n), if sensor { "data" } else { "state" })
}

pub fn command_topic(n: &Node) -> String {
    format!("{}/cmd", base_topic(n))
}

pub fn status_topic(n: &Node) -> String {
    format!("{}/status", base_topic(n))
}

/// Mäklaren enheten `n` ansluter till, och dess adress.
pub fn broker_of<'a>(t: &'a Topology, n: &Node) -> Option<(&'a Node, Ipv4Addr)> {
    let wanted = config_of(n)?.broker.trim();
    let brokers = t.nodes.iter().filter(|x| broker_service(x).is_some());
    if let Ok(ip) = wanted.parse::<Ipv4Addr>() {
        return brokers
            .into_iter()
            .find(|x| crate::radius::addresses(t, x).contains(&ip))
            .map(|x| (x, ip));
    }
    brokers
        .into_iter()
        .filter(|x| wanted.is_empty() || x.name == wanted)
        .find_map(|x| crate::radius::addresses(t, x).first().map(|ip| (x, *ip)))
}

/// Enheterna som använder mäklaren `broker`, i namnordning.
pub fn devices_of<'a>(t: &'a Topology, broker: &Node) -> Vec<&'a Node> {
    let mut v: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| broker_of(t, n).is_some_and(|b| b.0.id == broker.id))
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// Får `user` läsa (`write` falskt) eller skriva ämnet? Utan någon ACL-rad får
/// alla inloggade allt.
pub fn allowed(s: &Service, user: &str, topic: &str, write: bool) -> bool {
    s.mqtt_acl.is_empty()
        || s.mqtt_acl.iter().any(|a| {
            a.user == user
                && mqtt::matches(&a.topic, topic)
                && match a.access {
                    MqttAccess::ReadWrite => true,
                    MqttAccess::Read => !write,
                    MqttAccess::Write => write,
                }
        })
}

/// Mäklarens användare som går att skriva i filerna (utan dubbletter).
pub fn accounts(s: &Service) -> Vec<&Account> {
    let mut out: Vec<&Account> = Vec::new();
    for a in &s.accounts {
        if user_ok(&a.name) && password_ok(&a.password) && !out.iter().any(|x| x.name == a.name) {
            out.push(a);
        }
    }
    out
}

/// Ligger `ip` i samma nät som `cidr` (t.ex. `10.0.0.1/24`)?
fn same_subnet(cidr: &str, ip: Ipv4Addr) -> bool {
    let Some((a, p)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(a), Ok(p)) = (a.trim().parse::<Ipv4Addr>(), p.trim().parse::<u32>()) else {
        return false;
    };
    let mask = u32::MAX.checked_shl(32 - p.min(32)).unwrap_or(0);
    u32::from(a) & mask == u32::from(ip) & mask
}

/// Brandväggar och access-listor som stoppar MQTT mellan en enhet och dess
/// mäklare: (enhet, text).
pub fn blocked(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out: Vec<(NodeId, String)> = Vec::new();
    if !used(t)
        || !t.nodes.iter().any(|n| {
            !n.ns.firewall_rules.is_empty() || !n.ns.firewall_zones.is_empty() || !n.ns.acls.is_empty()
        })
    {
        return out;
    }
    // Vägen letas utan regler (annars slutar den vid den som stoppar).
    let mut open = t.clone();
    for n in &mut open.nodes {
        n.ns.firewall_rules.clear();
        n.ns.firewall_zones.clear();
        n.ns.acls.clear();
        n.ns.acl_bind.clear();
    }
    for n in t.nodes.iter().filter(|n| n.ns.iot.is_some()) {
        let Some((broker, dst)) = broker_of(t, n) else {
            continue;
        };
        let Some(src) = crate::radius::addresses(t, n).first().copied() else {
            continue;
        };
        let Some((_, s)) = broker_service(broker) else {
            continue;
        };
        let port = crate::services::port(s);
        let Ok(trace) = crate::pathtrace::trace(&open, n.id, &dst.to_string(), None) else {
            continue;
        };
        for (i, hop) in trace.hops.iter().enumerate() {
            let Some(r) = t.node(hop.node) else { continue };
            // Gränssnittet in (kabeln till hoppet före) och ut.
            let iface = |link: Option<&LinkId>| {
                link.and_then(|l| t.link(*l))
                    .and_then(|l| l.ends_for(r.id))
                    .map(|(me, _)| me.iface.name.clone())
            };
            let into = i.checked_sub(1).and_then(|j| iface(trace.hops[j].links.last()));
            let outof = iface(hop.links.first());
            let (Some(into), Some(outof)) = (into, outof) else {
                continue;
            };
            // Med VLAN-gränssnitt står zonerna på dem, inte på kabelns gränssnitt.
            let sub = |name: String, addr: Ipv4Addr| {
                t.links_of(r.id)
                    .filter_map(|l| l.ends_for(r.id))
                    .filter(|(me, _)| me.iface.name == name)
                    .flat_map(|(me, _)| me.iface.vlans.iter().map(|v| (me.iface.name.clone(), v)))
                    .find(|(_, v)| v.addrs.iter().any(|a| same_subnet(a, addr)))
                    .map_or(name, |(base, v)| format!("{base}.{}", v.vid))
            };
            let into = sub(into, src);
            let outof = sub(outof, dst);
            let fw = !r.ns.firewall_rules.is_empty() || !r.ns.firewall_zones.is_empty();
            let denied = fw
                && crate::firewall::decide(
                    r,
                    &into,
                    &outof,
                    src.into(),
                    dst.into(),
                    FirewallProto::Tcp,
                    port,
                )
                .is_some_and(|v| v.action != crate::model::FirewallAction::Allow);
            let listed = [(&into, false), (&outof, true)].into_iter().any(|(name, out)| {
                crate::acl::bound(r, name, out).is_some_and(|a| {
                    !a.check(&crate::acl::Packet::ports(6, src, 40000, dst, port))
                        .permit
                })
            });
            if denied || listed {
                let text = format!(
                    "{}: {} stoppar MQTT (TCP {port}) mellan {} och mäklaren {}.",
                    r.name,
                    if denied { "brandväggen" } else { "access-listan" },
                    n.name,
                    broker.name
                );
                if !out.iter().any(|x| x.1 == text) {
                    out.push((r.id, text));
                }
            }
        }
    }
    out
}

/// En vanlig dator: ingen IoT-enhet och inga tjänster.
fn office(n: &Node) -> bool {
    n.kind == NodeKind::Pc && n.ns.iot.is_none() && n.ns.phone.is_none() && n.ns.services.is_empty()
}

/// Problem med mäklaren och enheterna, för `validate`: (enhet, fel, text).
pub fn problems(t: &Topology) -> Vec<(NodeId, bool, String)> {
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| n.ns.iot.is_some()) {
        let Some(c) = config_of(n) else { continue };
        if n.kind != NodeKind::Pc {
            out.push((n.id, true, format!("{}: en IoT-enhet är en dator (Pc).", n.name)));
        }
        if !c.user.is_empty() && !user_ok(&c.user) {
            out.push((
                n.id,
                true,
                format!(
                    "{}: användarnamnet får bara ha bokstäver, siffror och . _ - (högst 32).",
                    n.name
                ),
            ));
        }
        if !password_ok(&c.password) {
            out.push((
                n.id,
                true,
                format!("{}: lösenordet får vara högst 64 tecken utan styrtecken.", n.name),
            ));
        }
        if !c.topic.is_empty() && !topic_ok(c.topic.trim_end_matches('/'), false) {
            out.push((
                n.id,
                true,
                format!("{}: ämnet får inte ha jokertecken eller mellanslag.", n.name),
            ));
        }
        if c.interval > INTERVAL_MAX {
            out.push((
                n.id,
                true,
                format!("{}: intervallet ska vara högst 3600 sekunder.", n.name),
            ));
        }
        let Some((broker, _)) = broker_of(t, n) else {
            out.push((
                n.id,
                false,
                format!("{}: det finns ingen MQTT-mäklare med en fast adress.", n.name),
            ));
            continue;
        };
        let Some((_, s)) = broker_service(broker) else {
            continue;
        };
        match accounts(s).iter().find(|a| a.name == c.user) {
            _ if c.user.is_empty() => {
                if !s.mqtt_anonymous {
                    out.push((
                        n.id,
                        false,
                        format!(
                            "{}: ingen användare är vald, och {} tar inte emot anonyma anslutningar.",
                            n.name, broker.name
                        ),
                    ));
                }
            }
            None => out.push((
                n.id,
                false,
                format!(
                    "{}: användaren {} finns inte hos mäklaren {}.",
                    n.name, c.user, broker.name
                ),
            )),
            Some(a) if password_or_default(&a.password) != password_or_default(&c.password) => out.push((
                n.id,
                false,
                format!(
                    "{}: lösenordet för {} stämmer inte med mäklarens.",
                    n.name, c.user
                ),
            )),
            Some(_) => {}
        }
        let mut need = vec![(status_topic(n), true), (data_topic(n), true)];
        if !c.kind.is_sensor() {
            need.push((command_topic(n), false));
        }
        if let Some((topic, _)) = need.iter().find(|(x, write)| !allowed(s, &c.user, x, *write)) {
            out.push((
                n.id,
                false,
                format!("{}: mäklarens ACL stoppar enhetens eget ämne {topic}.", n.name),
            ));
        }
        // Samma nät som en kontorsdator: då går det inte att skilja dem åt.
        let mine: Vec<Ipv4Addr> = crate::radius::addresses(t, n);
        let same = t.nodes.iter().filter(|x| office(x)).find(|x| {
            t.links_of(x.id).any(|l| {
                l.ends_for(x.id).is_some_and(|(me, _)| {
                    me.iface
                        .addrs
                        .iter()
                        .any(|a| mine.iter().any(|ip| same_subnet(a, *ip)))
                })
            })
        });
        if let Some(x) = same {
            out.push((
                n.id,
                false,
                format!(
                    "{}: IoT-enheten ligger i samma nät som datorn {}. Lägg IoT i ett eget VLAN.",
                    n.name, x.name
                ),
            ));
        }
    }
    for n in &t.nodes {
        let Some((_, s)) = broker_service(n) else {
            continue;
        };
        if crate::radius::addresses(t, n).is_empty() {
            out.push((
                n.id,
                false,
                format!("{}: MQTT-mäklaren behöver en fast adress.", n.name),
            ));
        }
        if s.mqtt_anonymous {
            out.push((
                n.id,
                false,
                format!("{}: mäklaren tar emot anonyma anslutningar.", n.name),
            ));
        }
        if !s.https {
            out.push((
                n.id,
                false,
                format!(
                    "{}: mäklaren kör utan TLS, så lösenord och värden går i klartext.",
                    n.name
                ),
            ));
        }
        for a in &s.accounts {
            if !user_ok(&a.name) || !password_ok(&a.password) {
                out.push((
                    n.id,
                    true,
                    format!(
                        "{}: användarnamnet får bara ha bokstäver, siffror och . _ - (högst 32).",
                        n.name
                    ),
                ));
                break;
            }
        }
        if s.mqtt_acl
            .iter()
            .any(|a| !topic_ok(&a.topic, true) || !(a.user.is_empty() || user_ok(&a.user)))
        {
            out.push((
                n.id,
                true,
                format!("{}: en ACL-rad har ett ogiltigt ämne eller användarnamn.", n.name),
            ));
        }
        for (i, r) in s.mqtt_rules.iter().enumerate() {
            if let Err(why) = broker::rule(t, n, r) {
                out.push((n.id, false, format!("{}: regel {}: {why}.", n.name, i + 1)));
            }
        }
        if !broker::installed() {
            out.push((
                n.id,
                false,
                format!(
                    "{}: mosquitto är inte installerat, så mäklaren startar inte.",
                    n.name
                ),
            ));
        }
    }
    for (node, text) in blocked(t) {
        out.push((node, false, text));
    }
    out
}

#[cfg(test)]
mod tests;
