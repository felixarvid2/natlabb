//! Den gemensamma beskrivningen av en enhet, oberoende av tillverkare.
//! Tolkarna (`parse`, `junos`, `routeros`) fyller den, och `build` gör
//! ritningen av den. Ciscos inställningsrader körs sedan i kommandotolken;
//! Junos och RouterOS ger i stället en lista med inställningar ([`Set`]) som
//! `build::apply` skriver in i ritningen.

use std::net::{IpAddr, Ipv4Addr};

use super::parse::{self, Line};
use crate::acl::Acl;
use crate::model::{FirewallAction, FirewallProto, ForwardProto, NodeId};

pub const MAX_ITEMS: usize = 5000;
const MAX_NOTES: usize = 1000;

/// Ett gränssnitt i en inställning. Namnet i `canon` är i gemensam form:
/// fysiska portar innehåller `ethernet` eller `serial`, kanalgrupper heter
/// `port-channelN`, VLAN-gränssnitt `vlanN` och undergränssnitt `PORT.N`.
#[derive(Default, Debug)]
pub struct CIf {
    pub canon: String,
    /// Som det stod i filen.
    pub shown: String,
    pub no: usize,
    /// Raderna som går till kommandotolken (bara Cisco).
    pub lines: Vec<Line>,
    pub ips: Vec<(Ipv4Addr, u8)>,
    /// IPv6-adresser med prefix (Junos och RouterOS).
    pub v6: Vec<String>,
    pub mtu: Option<u32>,
    pub vrf: String,
    /// Något annat i inställningen hänvisar till porten: rita den.
    pub wanted: bool,
    pub dhcp: bool,
    pub switchport: bool,
    pub routed: bool,
    pub trunk: bool,
    pub access: Option<u16>,
    /// `switchport mode access` eller `switchport access vlan` står där.
    pub explicit_access: bool,
    pub allowed: Option<Vec<u16>>,
    /// Otaggat VLAN på en trunk (Junos och RouterOS).
    pub native: Option<u16>,
    pub native_line: bool,
    pub shutdown: bool,
    pub desc: String,
    /// Kanalgrupp och om den är `on` (statisk).
    pub group: Option<(u32, bool)>,
    /// VLAN för ett undergränssnitt, och om det är `native`.
    pub encap: Option<(u16, bool)>,
    pub nat: bool,
    pub standby: Vec<Line>,
    /// Noden och namnet när porten har fått en plats i ritningen.
    pub at: Option<(NodeId, String)>,
}

impl CIf {
    pub fn is_physical(&self) -> bool {
        !self.canon.contains('.')
            && ["ethernet", "gigethernet", "gige", "serial"]
                .iter()
                .any(|t| self.canon.contains(t))
    }

    pub fn parent(&self) -> Option<&str> {
        self.canon.split_once('.').map(|(p, _)| p)
    }

    pub fn number(&self, prefix: &str) -> Option<u32> {
        self.canon.strip_prefix(prefix)?.parse().ok()
    }

    pub fn svi(&self) -> Option<u16> {
        self.number("vlan")
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| (1..=4094).contains(v))
    }

    pub fn has_ip(&self) -> bool {
        !self.ips.is_empty() || self.dhcp
    }

    /// Har porten en adress av något slag?
    pub fn addressed(&self) -> bool {
        self.has_ip() || !self.v6.is_empty()
    }
}

/// En enhet ur Junos eller RouterOS.
#[derive(Debug, Default)]
pub struct Device {
    /// Namnet och filen, i samma form som för Cisco.
    pub src: parse::Device,
    pub ifs: Vec<CIf>,
    pub items: Vec<Item>,
    /// Det som inte togs med: rad, text (utan hemligheter) och varför.
    pub notes: Vec<(usize, String, String)>,
    pub assumed: Vec<String>,
    /// Rader utan betydelse i Nätlabb.
    pub ignored: usize,
}

impl Device {
    pub fn new(file: &str) -> Device {
        Device {
            src: parse::Device {
                file: file.to_string(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub fn note(&mut self, no: usize, text: &str, why: impl Into<String>) {
        if self.notes.len() < MAX_NOTES {
            self.notes
                .push((no, text.chars().take(100).collect(), why.into()));
        }
    }

    pub fn item(&mut self, no: usize, text: &str, set: Set) {
        if self.items.len() < MAX_ITEMS {
            self.items.push(Item {
                no,
                text: text.chars().take(100).collect(),
                set,
            });
        }
    }

    /// Gränssnittet med det namnet, skapat om det saknas. `None` när det blir
    /// för många.
    pub fn iface(&mut self, canon: &str, shown: &str, no: usize) -> Option<&mut CIf> {
        let at = match self.ifs.iter().position(|i| i.canon == canon) {
            Some(at) => at,
            None => {
                if self.ifs.len() >= super::build::MAX_IFACES {
                    return None;
                }
                self.ifs.push(CIf {
                    canon: canon.to_string(),
                    shown: shown.to_string(),
                    no,
                    ..Default::default()
                });
                self.ifs.len() - 1
            }
        };
        self.ifs.get_mut(at)
    }
}

/// En inställning med raden den kom från.
#[derive(Debug)]
pub struct Item {
    pub no: usize,
    pub text: String,
    pub set: Set,
}

/// En sida i en brandväggsregel.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Side {
    #[default]
    Any,
    Zone(String),
    /// Ett gränssnitt i gemensam form.
    Port(String),
}

/// En brandväggsregel.
#[derive(Debug, Default)]
pub struct Rule {
    pub in_side: Side,
    pub out_side: Side,
    pub source: String,
    pub destination: String,
    pub proto: FirewallProto,
    pub port: u16,
    pub action: FirewallAction,
    pub log: bool,
}

/// En inställning som `build::apply` skriver in i ritningen. Gränssnitt
/// anges i gemensam form.
#[derive(Debug)]
pub enum Set {
    VlanName(u16, String),
    Stp {
        on: bool,
        rstp: bool,
        priority: Option<u16>,
    },
    Mstp(crate::mstp::Mstp),
    Lldp,
    Nameserver(IpAddr),
    Ntp(Ipv4Addr),
    Syslog(Ipv4Addr),
    DomainName(String),
    Vrf(String),
    Gre(crate::gre::Gre),
    Route {
        dest: String,
        via: Option<IpAddr>,
        port: Option<String>,
        vrf: String,
    },
    RouterId(Ipv4Addr),
    Ospf {
        vrf: String,
        default_originate: bool,
    },
    OspfIface {
        vrf: String,
        port: String,
        area: String,
        cost: u16,
        passive: bool,
        hello: Option<u16>,
    },
    Isis {
        area: String,
        system_id: String,
        level: String,
    },
    IsisIface {
        port: String,
        level: String,
        metric: u32,
        passive: bool,
    },
    Bgp {
        vrf: String,
        asn: u32,
    },
    BgpNeighbor {
        vrf: String,
        address: IpAddr,
        remote_as: u32,
        next_hop_self: bool,
    },
    BgpNetwork {
        vrf: String,
        net: String,
    },
    BgpRedistribute {
        vrf: String,
        connected: bool,
        ospf: bool,
    },
    Vrrp {
        port: String,
        vrid: u8,
        priority: u8,
        vip: IpAddr,
        preempt: bool,
        advert: u8,
        track: Option<String>,
    },
    DhcpServer {
        port: String,
        start: Ipv4Addr,
        end: Ipv4Addr,
        gateway: Option<Ipv4Addr>,
        dns: Vec<Ipv4Addr>,
        lease_secs: u32,
    },
    /// Uppgifter till en DHCP-server som hittas på nätet, inte på porten.
    DhcpPool {
        net: (Ipv4Addr, u8),
        start: Ipv4Addr,
        end: Ipv4Addr,
        gateway: Option<Ipv4Addr>,
        dns: Vec<Ipv4Addr>,
        lease_secs: u32,
        ports: Vec<String>,
    },
    Relay {
        port: String,
        server: Ipv4Addr,
    },
    Acl(Acl),
    AclBind {
        port: String,
        out: bool,
        acl: String,
    },
    /// KällNAT (maskering) ut genom porten. `sources` tomt = alla.
    NatOut {
        port: String,
        sources: Vec<(Ipv4Addr, u8)>,
    },
    Forward {
        port: String,
        proto: ForwardProto,
        external: u16,
        to: String,
        internal: u16,
    },
    Zone {
        name: String,
        ports: Vec<String>,
        policy: FirewallAction,
    },
    Rule(Rule),
    /// Neka in från WAN utom vidarebefordrade portar.
    StdFirewall,
}

/// Är ordet något som bär en hemlighet? Delarna mellan `-`, `_` och `.`
/// prövas, så att `authentication-key` och `wpa2-pre-shared-key` hittas men
/// inte `keepalive`.
pub fn secret_word(w: &str) -> bool {
    const PARTS: [&str; 11] = [
        "password",
        "passwords",
        "passwd",
        "secret",
        "secrets",
        "key",
        "community",
        "psk",
        "passphrase",
        "token",
        "credentials",
    ];
    w.to_ascii_lowercase()
        .split(['-', '_', '.'])
        .any(|p| PARTS.contains(&p))
}

/// Ser värdet ut som en hash eller en adress med lösenord i?
pub fn secret_value(v: &str) -> bool {
    let b = v.as_bytes();
    // `$1$`, `$6$`, `$9$` ...
    (b.len() > 3 && b[0] == b'$' && b[1].is_ascii_digit() && b[2] == b'$')
        || (v.contains("://") && v.contains('@'))
}

/// `a.b.c.d/len` som (adress, prefix).
pub fn cidr4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.split_once('/')?;
    let len: u8 = len.parse().ok().filter(|l| *l <= 32)?;
    Some((ip.parse().ok()?, len))
}

/// `adress/len` för IPv6, i normaliserad form.
pub fn cidr6(s: &str) -> Option<String> {
    let (ip, len) = s.split_once('/')?;
    let len: u8 = len.parse().ok().filter(|l| *l <= 128)?;
    let ip: std::net::Ipv6Addr = ip.parse().ok()?;
    Some(format!("{ip}/{len}"))
}

pub fn contains(net: (Ipv4Addr, u8), a: Ipv4Addr) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(net.1.min(32))).unwrap_or(0);
    (u32::from(net.0) ^ u32::from(a)) & mask == 0
}
