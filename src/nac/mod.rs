//! Nätåtkomst efter användare: 802.1X med VLAN från RADIUS, MAC-inloggning
//! (MAB), gäst-VLAN och VLAN efter nekad inloggning.
//!
//! En switch får `natlabb nac-vakt` ([`daemon`]) i stället för skalvakten i
//! `crate::dot1x` när [`applies`] säger det: en port har någon inställning i
//! `PortNac`, eller switchens RADIUS-server i ritningen ger VLAN eller har
//! MAC-adresser. Andra switchar byggs precis som förut.
//!
//! - `hostapd` (drivrutinen `wired`) kan inte lägga en station i ett VLAN:
//!   den försöker skapa egna gränssnitt och nekar då inloggningen. Därför
//!   frågar `hostapd` vakten på 127.0.0.1 i managementnamnrymden. Vakten
//!   skickar frågan oförändrad till servern, kontrollerar svarets signatur och
//!   läser VLAN:et ur ett Access-Accept innan det går vidare.
//! - Vakten sätter portens VLAN (`bridge vlan` eller `tag`) innan den öppnar
//!   spärren, och stänger spärren innan VLAN:et återställs.
//! - MAC-inloggningen frågar servern med adressen som namn och lösenord och
//!   `Service-Type = Call-Check`.
//! - När en port öppnas börjar datorns DHCP-klient om, så att den får en
//!   adress i rätt nät.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::model::{Iface, Node, NodeKind, PortNac, Service, Topology, VlanMode};
use crate::{dot1x, radius};

pub mod daemon;
pub mod packet;
#[cfg(test)]
mod tests;

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "nac-vakt";
/// Raden i `hostapd`-konfigurationen som säger vilken server vakten frågar.
pub const SERVER_COMMENT: &str = "#natlabb-server=";
/// Sekunder utan 802.1X innan MAC-inloggning eller gäst-VLAN.
pub const DEFAULT_WAIT: u16 = 10;
pub const WAIT_RANGE: std::ops::RangeInclusive<u16> = 1..=600;
/// Högsta antal MAC-adresser i serverns lista.
pub const MAX_MAC_ACCOUNTS: usize = 64;

/// Portens inställningar, om den har 802.1X och något att göra utöver det.
pub fn settings(iface: &Iface) -> Option<&PortNac> {
    iface.nac.as_ref().filter(|n| iface.dot1x && !n.is_empty())
}

/// Ett giltigt VLAN-nummer.
pub fn vlan_ok(v: u16) -> bool {
    (1..=4094).contains(&v)
}

/// MAC-adressen som RADIUS vill ha den: tolv hexsiffror, gemener.
pub fn mac_plain(mac: &str) -> Option<String> {
    let mac = crate::model::mac_normalized(mac)?;
    Some(mac.chars().filter(|c| *c != ':').collect())
}

/// RADIUS-tjänsten i ritningen som switchen frågar.
pub fn server<'a>(t: &'a Topology, sw: &Node) -> Option<(&'a Node, &'a Service)> {
    let ip: Ipv4Addr = dot1x::config(sw)?.server;
    t.nodes.iter().find_map(|n| {
        let s = n.ns.services.iter().find(|s| radius::is_radius(s))?;
        radius::addresses(t, n).contains(&ip).then_some((n, s))
    })
}

/// Ger servern VLAN eller MAC-inloggning?
pub fn server_uses(s: &Service) -> bool {
    s.accounts.iter().any(|a| a.vlan.is_some()) || !s.mac_accounts.is_empty()
}

/// Behöver switchen `natlabb nac-vakt`?
pub fn applies(t: &Topology, sw: &Node) -> bool {
    dot1x::config(sw).is_some()
        && !dot1x::ports(t, sw).is_empty()
        && (dot1x::ends(t, sw).iter().any(|e| settings(e.1).is_some())
            || server(t, sw).is_some_and(|(_, s)| server_uses(s)))
}

/// VLAN:en som finns i switchens ritning. Bara dem får en användare hamna i.
pub fn known_vlans(t: &Topology, sw: &Node) -> BTreeSet<u16> {
    let mut out = BTreeSet::from([1]);
    out.extend(sw.switch.vlan_names.keys().copied());
    out.extend(sw.switch.dot1x.as_ref().and_then(|d| d.vlan));
    for (_, iface, _, _) in dot1x::ends(t, sw) {
        match &iface.vlan {
            VlanMode::None => {}
            VlanMode::Access(v) => {
                out.insert(*v);
            }
            VlanMode::Trunk(l) => out.extend(l),
        }
        out.extend(iface.native_vlan);
        out.extend(iface.voice_vlan);
    }
    out.retain(|v| vlan_ok(*v));
    out
}

/// Portens VLAN enligt ritningen, det vakten återställer till.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orig {
    /// Ingen inställning.
    Default,
    Access(u16),
    /// Trunk eller röstport: dess VLAN ändras aldrig.
    Trunk,
}

impl Orig {
    fn of(iface: &Iface) -> Orig {
        match &iface.vlan {
            _ if iface.voice_vlan.is_some() => Orig::Trunk,
            VlanMode::None => Orig::Default,
            VlanMode::Access(v) => Orig::Access(*v),
            VlanMode::Trunk(_) => Orig::Trunk,
        }
    }

    fn arg(self) -> String {
        match self {
            Orig::Default => "-".into(),
            Orig::Access(v) => format!("a{v}"),
            Orig::Trunk => "t".into(),
        }
    }

    fn parse(s: &str) -> Option<Orig> {
        match s {
            "-" => Some(Orig::Default),
            "t" => Some(Orig::Trunk),
            _ => s
                .strip_prefix('a')?
                .parse()
                .ok()
                .filter(|v| vlan_ok(*v))
                .map(Orig::Access),
        }
    }
}

/// En port så som vakten ser den.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortSpec {
    /// Portens namn (bondets för ett bond).
    pub name: String,
    /// Kärnenheterna.
    pub devs: Vec<String>,
    pub orig: Orig,
    pub mab: bool,
    pub wait: u16,
    pub guest: Option<u16>,
    pub fail: Option<u16>,
    /// Datorns DHCP-klient i andra änden: namnrymd och gränssnitt.
    pub client: Option<(String, String)>,
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn opt(v: Option<u16>) -> String {
    v.map_or_else(|| "-".into(), |v| v.to_string())
}

fn parse_opt(s: &str) -> Option<Option<u16>> {
    if s == "-" {
        return Some(None);
    }
    s.parse().ok().filter(|v| vlan_ok(*v)).map(Some)
}

impl PortSpec {
    fn arg(&self) -> String {
        let client = self
            .client
            .as_ref()
            .map_or_else(|| "-".into(), |(ns, i)| format!("{ns}/{i}"));
        format!(
            "{};{};{};{};{};{};{};{client}",
            self.name,
            self.devs.join("+"),
            self.orig.arg(),
            u8::from(self.mab),
            self.wait,
            opt(self.guest),
            opt(self.fail),
        )
    }

    fn parse(s: &str) -> Option<PortSpec> {
        let f: Vec<&str> = s.split(';').collect();
        let [name, devs, orig, mab, wait, guest, fail, client] = f[..] else {
            return None;
        };
        let devs: Vec<String> = devs.split('+').map(str::to_string).collect();
        if !dot1x::iface_ok(name) || !devs.iter().all(|d| dot1x::iface_ok(d)) {
            return None;
        }
        let client = match client {
            "-" => None,
            c => {
                let (ns, i) = c.split_once('/')?;
                if !name_ok(ns) || !dot1x::iface_ok(i) {
                    return None;
                }
                Some((ns.to_string(), i.to_string()))
            }
        };
        Some(PortSpec {
            name: name.to_string(),
            devs,
            orig: Orig::parse(orig)?,
            mab: match mab {
                "0" => false,
                "1" => true,
                _ => return None,
            },
            wait: wait.parse().ok().filter(|w| WAIT_RANGE.contains(w))?,
            guest: parse_opt(guest)?,
            fail: parse_opt(fail)?,
            client,
        })
    }
}

/// Portarna med 802.1X på switchen, i samma ordning som [`dot1x::port_devices`]
/// (port `i` är `eap{i}`).
pub fn port_specs(t: &Topology, sw: &Node) -> Vec<PortSpec> {
    let ends = dot1x::ends(t, sw);
    dot1x::port_devices(t, sw)
        .into_iter()
        .filter_map(|p| {
            let (_, iface, group, peer) = ends.iter().find(|e| e.0 == p.name && e.1.dot1x)?;
            let nac = settings(iface).cloned().unwrap_or_default();
            let client = t.node(peer.node).and_then(|n| {
                if !peer.iface.dhcp || !n.creates_netns() {
                    return None;
                }
                let ifname = match group {
                    Some(g) => crate::bond::iface_name(t, n.id, g.primary()),
                    None => {
                        let me = t
                            .links_of(sw.id)
                            .filter_map(|l| l.ends_for(sw.id))
                            .find(|(_, x)| x.node == peer.node && x.iface == peer.iface)?
                            .0;
                        t.placement(peer, me)?.ifname
                    }
                };
                (name_ok(&n.name) && dot1x::iface_ok(&ifname)).then(|| (n.name.clone(), ifname))
            });
            Some(PortSpec {
                name: p.name,
                devs: p.devs,
                orig: Orig::of(iface),
                mab: nac.mab,
                wait: nac.wait.unwrap_or(DEFAULT_WAIT).clamp(1, *WAIT_RANGE.end()),
                guest: nac.guest_vlan.filter(|v| vlan_ok(*v)),
                fail: nac.fail_vlan.filter(|v| vlan_ok(*v)),
                client,
            })
        })
        .collect()
}

/// Det vakten startas med.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    /// Switchens katalog ([`dot1x::switch_dir`]).
    pub dir: String,
    pub ovs: bool,
    /// Switchens namn.
    pub bridge: String,
    pub vlans: BTreeSet<u16>,
    pub ports: Vec<PortSpec>,
}

impl Args {
    pub fn of(t: &Topology, sw: &Node) -> Args {
        Args {
            dir: dot1x::switch_dir(sw.id),
            ovs: sw.kind == NodeKind::OvsSwitch,
            bridge: sw.name.clone(),
            vlans: known_vlans(t, sw),
            ports: port_specs(t, sw),
        }
    }

    pub fn args(&self) -> Vec<String> {
        let vlans: Vec<String> = self.vlans.iter().map(u16::to_string).collect();
        let mut v = vec![
            self.dir.clone(),
            if self.ovs { "ovs" } else { "linux" }.to_string(),
            self.bridge.clone(),
            vlans.join("+"),
        ];
        v.extend(self.ports.iter().map(PortSpec::arg));
        v
    }

    /// Bara exakt den form planen skriver godtas.
    pub fn parse(args: &[String]) -> Option<Args> {
        let [dir, kind, bridge, vlans, ports @ ..] = args else {
            return None;
        };
        let a = Args {
            dir: dir.clone(),
            ovs: match kind.as_str() {
                "ovs" => true,
                "linux" => false,
                _ => return None,
            },
            bridge: bridge.clone(),
            vlans: vlans
                .split('+')
                .map(|v| v.parse().ok().filter(|v| vlan_ok(*v)))
                .collect::<Option<_>>()?,
            ports: ports.iter().map(|p| PortSpec::parse(p)).collect::<Option<_>>()?,
        };
        let ok = dot1x::dir_ok(&a.dir, 's')
            && dot1x::iface_ok(&a.bridge)
            && !a.ports.is_empty()
            && a.args() == args;
        ok.then_some(a)
    }

    /// Switchens id, ur katalogen.
    pub fn id(&self) -> u32 {
        self.dir
            .rsplit_once('s')
            .and_then(|(_, n)| n.parse().ok())
            .unwrap_or(0)
    }
}

/// argv som startar vakten (den återvänder när vakten är igång). Den stoppas
/// av [`dot1x::stop_argv`].
pub fn start_argv(t: &Topology, sw: &Node) -> Vec<String> {
    let mut v = vec![crate::rstpd::exe(), COMMAND.to_string(), "start".to_string()];
    v.extend(Args::of(t, sw).args());
    v
}

/// Är argumenten efter `natlabb nac-vakt` de som planen ger?
pub fn args_ok(args: &[String]) -> bool {
    start_args(args).is_some()
}

/// Argumenten efter `natlabb nac-vakt start`, om de är av planens form.
pub fn start_args(args: &[String]) -> Option<Args> {
    let (a, rest) = args.split_first()?;
    (a == "start").then(|| Args::parse(rest)).flatten()
}

// ------------------------------------------------------------ läget

/// Hur en station kom in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    Dot1x,
    Mab,
    Guest,
    Fail,
}

impl How {
    pub fn label(self) -> &'static str {
        match self {
            How::Dot1x => "dot1x",
            How::Mab => "mab",
            How::Guest => "guest",
            How::Fail => "fail",
        }
    }
}

/// En inloggning ur en ports lägesfil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub user: String,
    pub mac: String,
    pub method: How,
    /// VLAN:et vakten lagt porten i. `None` = portens eget.
    pub vlan: Option<u16>,
}

/// Raderna i en lägesfil (`godkänd: anna (mac), 802.1X, VLAN 10`), från både
/// skalvakten och `nac-vakt`.
pub fn sessions(status: &str) -> Vec<Session> {
    status
        .lines()
        .filter_map(|l| {
            let (head, rest) = l.trim().split_once(": ")?;
            let (user, rest) = rest.split_once('(')?;
            let (mac, rest) = rest.split_once(')')?;
            let mac = crate::model::mac_normalized(mac)?;
            let method = match head {
                "godkänd" if rest.starts_with(", MAB") => How::Mab,
                "godkänd" => How::Dot1x,
                "gäst" => How::Guest,
                "nekad-VLAN" => How::Fail,
                _ => return None,
            };
            Some(Session {
                user: match user.trim() {
                    "" => "-".into(),
                    u => u.chars().filter(|c| !c.is_control()).take(64).collect(),
                },
                mac,
                method,
                vlan: rest.rsplit_once("VLAN ").and_then(|(_, v)| v.trim().parse().ok()),
            })
        })
        .take(16)
        .collect()
}

// ------------------------------------------------------------ ritningen

/// VLAN:et ritningen pekar ut för porten: användarens eller MAC-adressens på
/// servern, annars gäst- eller nekad-VLAN. `None` = portens eget. Lösenordet
/// avgör om inloggningen godtas.
fn predicted(t: &Topology, sw: &Node, iface: &Iface, peer: &crate::model::Endpoint) -> Option<u16> {
    let s = server(t, sw)?.1;
    let nac = settings(iface).cloned().unwrap_or_default();
    if let Some(login) = &peer.iface.eap {
        let name = login.identity.trim();
        let account = s.accounts.iter().find(|a| a.name.trim() == name);
        return match account {
            Some(a) if password_of(&a.password) == password_of(&login.password) => a.vlan,
            _ => nac.fail_vlan,
        };
    }
    let mac = mac_plain(&peer.iface.mac);
    let listed = nac
        .mab
        .then(|| {
            s.mac_accounts
                .iter()
                .find(|m| mac.is_some() && mac_plain(&m.mac) == mac)
        })
        .flatten();
    match listed {
        Some(m) => m.vlan,
        None => nac.guest_vlan,
    }
}

fn password_of(p: &str) -> &str {
    if p.is_empty() {
        crate::mail::DEFAULT_PASSWORD
    } else {
        p
    }
}

/// Ritningen som vägspårningen ser den: varje port med nätåtkomst står i det
/// VLAN den väntas få.
pub fn analysis(t: &Topology) -> std::borrow::Cow<'_, Topology> {
    let mut set = Vec::new();
    for sw in &t.nodes {
        if !applies(t, sw) {
            continue;
        }
        for l in t.links_of(sw.id) {
            let Some((me, peer)) = l.ends_for(sw.id) else {
                continue;
            };
            if me.iface.dot1x
                && Orig::of(&me.iface) != Orig::Trunk
                && let Some(v) = predicted(t, sw, &me.iface, peer)
                && known_vlans(t, sw).contains(&v)
            {
                set.push((l.id, sw.id, v));
            }
        }
    }
    if set.is_empty() {
        return std::borrow::Cow::Borrowed(t);
    }
    let mut out = t.clone();
    for (link, sw, v) in set {
        if let Some(l) = out.link_mut(link) {
            let me = if l.a.node == sw { &mut l.a } else { &mut l.b };
            me.iface.vlan = VlanMode::Access(v);
        }
    }
    std::borrow::Cow::Owned(out)
}

// ------------------------------------------------------------ validate

/// En fast MAC-adress som går att sätta: rätt form och ingen gruppadress.
pub fn fixed_mac(mac: &str) -> Option<String> {
    crate::model::mac_normalized(mac)
        .filter(|m| !m.as_bytes().get(1).is_some_and(|c| b"13579bdf".contains(c)))
}

/// Problem med nätåtkomsten: (nodens id, meddelandet).
pub fn problems(t: &Topology) -> Vec<(crate::model::NodeId, String)> {
    let mut out = Vec::new();
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            let Some(n) = t.node(ep.node) else { continue };
            let port = format!("{} på {}", ep.iface.name, n.name);
            if !ep.iface.mac.trim().is_empty() {
                match crate::model::mac_normalized(&ep.iface.mac) {
                    Some(m) if fixed_mac(&m).is_none() => {
                        out.push((
                            n.id,
                            format!("MAC-adressen på {port} är en gruppadress och kan inte användas."),
                        ));
                    }
                    Some(_) => {}
                    None => out.push((
                        n.id,
                        format!("MAC-adressen på {port} ska skrivas som aa:bb:cc:dd:ee:ff."),
                    )),
                }
            }
            let Some(p) = ep.iface.nac.as_ref().filter(|p| !p.is_empty()) else {
                continue;
            };
            if !n.kind.is_switch() || !ep.iface.dot1x {
                out.push((
                    n.id,
                    format!(
                        "MAC-inloggning, gäst-VLAN och nekad-VLAN på {port} kräver 802.1X på en \
                         switchport."
                    ),
                ));
                continue;
            }
            if n.switch.qinq {
                out.push((
                    n.id,
                    format!(
                        "Nätåtkomst efter användare går inte på operatörsswitchen {}.",
                        n.name
                    ),
                ));
            }
            if Orig::of(&ep.iface) == Orig::Trunk {
                out.push((
                    n.id,
                    format!("Porten {port} är en trunk och kan inte byta VLAN efter användare."),
                ));
            }
            let mgmt = n.switch.dot1x.as_ref().map(|d| d.vlan.unwrap_or(1));
            for (what, v) in [("Gäst-VLAN", p.guest_vlan), ("Nekad-VLAN", p.fail_vlan)] {
                let Some(v) = v else { continue };
                if !vlan_ok(v) {
                    out.push((n.id, format!("{what} på {port} ska vara 1 till 4094.")));
                    continue;
                }
                if mgmt == Some(v) {
                    out.push((
                        n.id,
                        format!("{what} på {port} är samma VLAN som switchens management."),
                    ));
                }
                if !vlan_carried(t, n, v) {
                    out.push((
                        n.id,
                        format!(
                            "{what} {v} på {port} finns inte på någon annan port i {}.",
                            n.name
                        ),
                    ));
                }
            }
            if p.wait.is_some_and(|w| !WAIT_RANGE.contains(&w)) {
                out.push((
                    n.id,
                    format!("Väntetiden på {port} ska vara 1 till 600 sekunder."),
                ));
            }
            if p.mab && !server(t, n).is_some_and(|(_, s)| !s.mac_accounts.is_empty()) {
                out.push((
                    n.id,
                    format!("MAC-inloggning på {port} men RADIUS-servern har ingen MAC-adress."),
                ));
            }
        }
    }
    for sw in &t.nodes {
        if !applies(t, sw) {
            continue;
        }
        let Some((srv, s)) = server(t, sw) else {
            continue;
        };
        let known = known_vlans(t, sw);
        let users = s.accounts.iter().map(|a| (a.name.clone(), a.vlan));
        let macs = s.mac_accounts.iter().map(|m| (m.mac.clone(), m.vlan));
        for (who, v) in users.chain(macs) {
            if let Some(v) = v
                && vlan_ok(v)
                && !known.contains(&v)
            {
                out.push((
                    srv.id,
                    format!("VLAN {v} för {who} finns inte i switchen {}.", sw.name),
                ));
            }
        }
    }
    out
}

/// Bär någon port i switchen VLAN:et, eller har det fått ett namn?
fn vlan_carried(t: &Topology, sw: &Node, v: u16) -> bool {
    v == 1 || known_vlans(t, sw).contains(&v)
}

/// Problem med serverns VLAN-nummer och MAC-lista, för `radius::problems`.
pub fn server_problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    for a in &s.accounts {
        if a.vlan.is_some_and(|v| !vlan_ok(v)) {
            out.push(format!("Användaren {} har ett VLAN utanför 1 till 4094.", a.name));
        }
    }
    let mut seen = BTreeSet::new();
    for m in &s.mac_accounts {
        match mac_plain(&m.mac) {
            None => out.push(format!(
                "MAC-adressen \"{}\" ska skrivas som aa:bb:cc:dd:ee:ff.",
                m.mac.chars().take(20).collect::<String>()
            )),
            Some(p) => {
                if s.accounts.iter().any(|a| a.name.trim() == p) {
                    out.push(format!("Användarnamnet {p} krockar med en MAC-adress."));
                }
                if !seen.insert(p) {
                    out.push(format!("MAC-adressen {} står två gånger.", m.mac));
                }
            }
        }
        if m.vlan.is_some_and(|v| !vlan_ok(v)) {
            out.push(format!(
                "MAC-adressen {} har ett VLAN utanför 1 till 4094.",
                m.mac
            ));
        }
    }
    if s.mac_accounts.len() > MAX_MAC_ACCOUNTS {
        out.push(format!("Högst {MAX_MAC_ACCOUNTS} MAC-adresser."));
    }
    out
}
