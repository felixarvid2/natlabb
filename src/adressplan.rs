//! Adressplaneraren (VLSM): delar upp ett nät efter antalet enheter i ritningens
//! segment och lägger in de nya adresserna.
//!
//! Segmenten är desamma som i resten av programmet ([`addressing::l2_segments`]).
//! Allt som pekar på en gammal adress (gateway, rutter, regler, DNS-poster,
//! VRRP, tunnlar, labbtester m.m.) skrivs om genom att hela ritningen gås igenom
//! som JSON, så att även nya fält kommer med. Det som inte säkert går att
//! översätta lämnas orört och listas under "Se över själv".

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use serde_json::Value;

use crate::addressing::{self, L2Segment};
use crate::i18n::{tr, trf};
use crate::model::{LinkId, NodeId, NodeKind, Topology};

/// Flest delar kalkylatorn delar ett nät i.
pub const MAX_SPLIT: u32 = 1024;

/// Ett IPv4-nät: nätadressen och prefixlängden.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct Net {
    pub base: u32,
    pub len: u8,
}

fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len.min(32)))
    }
}

impl Net {
    pub fn new(ip: Ipv4Addr, len: u8) -> Net {
        let len = len.min(32);
        Net {
            base: u32::from(ip) & mask(len),
            len,
        }
    }

    /// `10.0.0.0/16`; värdbitar nollas.
    pub fn parse(s: &str) -> Option<Net> {
        let (ip, len) = s.trim().split_once('/')?;
        let len: u8 = len.trim().parse().ok().filter(|l| *l <= 32)?;
        Some(Net::new(ip.trim().parse().ok()?, len))
    }

    pub fn size(self) -> u64 {
        1u64 << (32 - u32::from(self.len))
    }

    pub fn last(self) -> u32 {
        self.base | !mask(self.len)
    }

    pub fn contains(self, ip: u32) -> bool {
        ip & mask(self.len) == self.base
    }

    pub fn covers(self, o: Net) -> bool {
        self.len <= o.len && self.contains(o.base)
    }

    pub fn overlaps(self, o: Net) -> bool {
        self.covers(o) || o.covers(self)
    }

    /// Antal adresser som går att ge ut: utom nät och broadcast, men båda i /31
    /// och den enda i /32.
    pub fn usable(self) -> u32 {
        match self.len {
            32 => 1,
            31 => 2,
            _ => (self.size() - 2).min(u64::from(u32::MAX)) as u32,
        }
    }

    /// Första och sista användbara adressen.
    pub fn hosts(self) -> (u32, u32) {
        if self.len >= 31 {
            (self.base, self.last())
        } else {
            (self.base + 1, self.last() - 1)
        }
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.len)
    }
}

// ---------------------------------------------------------------- kalkylatorn

/// Vad kalkylatorn visar om ett nät.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Calc {
    pub network: String,
    pub broadcast: String,
    pub mask: String,
    pub wildcard: String,
    pub first: String,
    pub last: String,
    pub addresses: u64,
    pub usable: u32,
}

pub fn calc(n: Net) -> Calc {
    let ip = |v: u32| Ipv4Addr::from(v).to_string();
    let (first, last) = n.hosts();
    Calc {
        network: n.to_string(),
        broadcast: ip(n.last()),
        mask: ip(mask(n.len)),
        wildcard: ip(!mask(n.len)),
        first: ip(first),
        last: ip(last),
        addresses: n.size(),
        usable: n.usable(),
    }
}

/// Delar nätet i `parts` lika stora delar (avrundat uppåt till en tvåpotens).
pub fn split(n: Net, parts: u32) -> Result<Vec<Net>, String> {
    if !(1..=MAX_SPLIT).contains(&parts) {
        return Err(trf(format!("Dela i 1 till {MAX_SPLIT} delar.")));
    }
    let bits = parts.next_power_of_two().trailing_zeros() as u8;
    let len = n.len + bits;
    if len > 32 {
        return Err(trf(format!("{n} är för litet för att delas i {parts} delar.")));
    }
    let size = 1u64 << (32 - u32::from(len));
    Ok((0..parts.next_power_of_two())
        .map(|i| Net {
            base: n.base + (u64::from(i) * size) as u32,
            len,
        })
        .collect())
}

// ---------------------------------------------------------------- segmenten

/// Ett segment i ritningen.
#[derive(Clone, Debug, PartialEq)]
pub struct Seg {
    /// Stabilt namn för inställningarna (lås, plats för).
    pub key: String,
    pub name: String,
    /// En länk mellan två routrar.
    pub router_link: bool,
    /// En loopbackadress (/32).
    pub loopback: bool,
    pub vlan: Option<u16>,
    /// Nätet segmentet har i dag.
    pub old: Option<Net>,
    pub old6: Option<(Ipv6Addr, u8)>,
    /// (länk, nod, VLAN-subgränssnitt) i den logiska ritningen.
    pub ends: Vec<(LinkId, NodeId, Option<u16>)>,
    pub nodes: BTreeSet<NodeId>,
    /// Enheter som behöver en adress (även DHCP-klienter).
    pub devices: u32,
    pub dhcp_clients: u32,
    /// Finns en DHCP-server på nätet?
    pub dhcp_server: bool,
    /// Förslaget på "plats för".
    pub wanted: u32,
    /// Sitter ett befintligt gränssnitt i segmentet? Då låses det från början.
    pub external: bool,
    /// Routern nätet hör till, när det är en enda.
    pub router: Option<String>,
    /// Nätet ligger delvis i ett annat segments nät (t.ex. en kapad rutt):
    /// det låses från början.
    pub nested: bool,
}

impl Seg {
    /// Ett publikt eller reserverat IPv4-nät, till exempel leverantörens.
    pub fn public(&self) -> bool {
        !self.loopback && self.old.is_some_and(|n| !Ipv4Addr::from(n.base).is_private())
    }

    /// Nät som behåller sina adresser tills någon säger annat.
    pub fn locked_at_first(&self) -> bool {
        self.external || self.nested || self.public()
    }
}

/// De adresser enheterna i ritningen har i segmentet, per nod.
fn assigned(t: &Topology, s: &L2Segment) -> Vec<(NodeId, Ipv4Addr, u8)> {
    let mut out = Vec::new();
    for &(l, n, v) in &s.ends {
        for a in addressing::end_addrs_vid(t, l, n, v) {
            if let Some((ip, len)) = a.split_once('/')
                && let (Ok(ip), Ok(len)) = (ip.trim().parse(), len.trim().parse())
            {
                out.push((n, ip, len));
            }
        }
    }
    out
}

/// Virtuella adresser (VRRP, HSRP och EVPN-gateway) på enheterna.
fn virtual_v4(t: &Topology) -> Vec<(NodeId, Ipv4Addr)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        for v in &n.ns.vrrp {
            if let Some((IpAddr::V4(ip), _)) = crate::vrrp::parse_address(&v.address) {
                out.push((n.id, ip));
            }
        }
        for g in &n.ns.hsrp {
            if let Some((ip, _)) = crate::hsrp::parse_address(&g.address) {
                out.push((n.id, ip));
            }
        }
    }
    for a in crate::evpn_gw::addresses(t) {
        if let Some(Ok(ip)) = a.split('/').next().map(str::parse) {
            out.push((0, ip));
        }
    }
    out
}

fn is_router(t: &Topology, n: NodeId) -> bool {
    t.node(n)
        .is_some_and(|n| n.kind == NodeKind::Router || n.system().is_some())
}

/// Loopbackadresser (MPLS och EVPN): (nod, adress).
fn loopbacks(t: &Topology) -> Vec<(NodeId, Ipv4Addr)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let m = n.ns.routing.mpls.as_ref().map(|m| &m.loopback);
        let e = n.ns.routing.evpn.as_ref().map(|e| &e.loopback);
        for s in [m, e].into_iter().flatten() {
            if let Ok(ip) = s.trim().parse()
                && !out.contains(&(n.id, ip))
            {
                out.push((n.id, ip));
            }
        }
    }
    out
}

/// Ändar som med flit saknar IPv4-adress: PPPoE-länkar och det överordnade
/// gränssnittet till VLAN-subgränssnitt.
fn no_address_wanted(lt: &Topology, l: LinkId, n: NodeId, v: Option<u16>) -> bool {
    let Some((me, peer)) = lt.link(l).and_then(|l| l.ends_for(n)) else {
        return false;
    };
    let pppoe = |n: NodeId, name: &str| {
        lt.node(n).is_some_and(|n| {
            crate::pppoe::client(n).is_some_and(|c| c.iface.trim() == name) || n.ns.pppoe_server.is_some()
        })
    };
    let ifname = |a, b| lt.placement(a, b).map_or_else(String::new, |p| p.ifname);
    (v.is_none() && !me.iface.vlans.is_empty())
        || pppoe(n, &ifname(me, peer))
        || pppoe(peer.node, &ifname(peer, me))
}

/// Segmenten i ritningen, i samma indelning som resten av programmet, plus
/// routrarnas loopbackar.
pub fn segments(t: &Topology) -> Vec<Seg> {
    // Med röst-VLAN och nätåtkomst räknas nätet som det byggs.
    let voice = crate::voip::analysis(t);
    let view = crate::nac::analysis(&voice);
    let t: &Topology = &view;
    let logical = crate::bond::logical(t);
    let lt: &Topology = &logical;
    let virt = virtual_v4(t);
    let name = |n: NodeId| lt.node(n).map(|n| n.name.clone()).unwrap_or_default();
    let mut out: Vec<Seg> = Vec::new();
    for s in addressing::l2_segments(t) {
        if s.ends.is_empty() {
            continue;
        }
        let assigned = assigned(lt, &s);
        let old = s.subnet.as_deref().and_then(Net::parse);
        let old6 = s.subnet6.as_deref().and_then(|a| {
            let (ip, len) = a.split_once('/')?;
            Some((ip.parse().ok()?, len.parse().ok()?))
        });
        let nodes: BTreeSet<NodeId> = s.ends.iter().map(|e| e.1).collect();
        let mut hosts: BTreeSet<Ipv4Addr> = assigned
            .iter()
            .map(|a| a.1)
            .filter(|ip| old.is_none_or(|o| o.contains(u32::from(*ip))))
            .collect();
        hosts.extend(
            virt.iter()
                .filter(|(n, ip)| {
                    (nodes.contains(n) || *n == 0) && old.is_some_and(|o| o.contains(u32::from(*ip)))
                })
                .map(|v| v.1),
        );
        let (mut dhcp_clients, mut bare) = (0u32, 0u32);
        for &(l, n, v) in &s.ends {
            if !addressing::end_addrs_vid(lt, l, n, v)
                .iter()
                .any(|a| a.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4()) || a.contains('.'))
            {
                let dhcp = v.is_none()
                    && lt
                        .link(l)
                        .and_then(|l| l.ends_for(n))
                        .is_some_and(|(e, _)| e.iface.dhcp);
                if dhcp {
                    dhcp_clients += 1;
                } else if !no_address_wanted(lt, l, n, v) {
                    bare += 1;
                }
            }
        }
        let devices = hosts.len() as u32 + dhcp_clients + bare;
        // Ett nät som bara har IPv6 ska inte få IPv4, inte heller när adresserna
        // delas ut (SLAAC, DHCPv6 eller ett delegerat prefix).
        let has_v6 = old6.is_some()
            || s.ends.iter().any(|&(l, n, _)| {
                lt.link(l)
                    .and_then(|l| l.ends_for(n))
                    .is_some_and(|(e, _)| !e.iface.auto6.is_off())
            });
        if devices == 0 || (old.is_none() && has_v6 && hosts.is_empty() && dhcp_clients == 0) {
            continue;
        }
        let dhcp_server = s.ends.iter().any(|&(l, n, v)| {
            let Some(node) = t.node(n) else { return false };
            let port = lt
                .link(l)
                .and_then(|l| l.ends_for(n))
                .and_then(|(me, peer)| lt.placement(me, peer))
                .map(|p| v.map_or(p.ifname.clone(), |v| format!("{}.{v}", p.ifname)));
            node.ns
                .dhcp_servers
                .iter()
                .any(|d| Some(&d.iface) == port.as_ref())
        }) || t.nodes.iter().flat_map(|n| &n.ns.dhcp_servers).any(|d| {
            let start = d.pool_start.trim().parse::<Ipv4Addr>();
            start.is_ok_and(|a| old.is_some_and(|o| o.contains(u32::from(a))))
        });
        let routers: Vec<NodeId> = nodes.iter().copied().filter(|n| is_router(t, *n)).collect();
        let router_link = s.ends.len() == 2 && routers.len() == 2;
        let switches: BTreeSet<String> = s
            .ends
            .iter()
            .filter_map(|&(l, n, _)| lt.link(l).map(|l| l.other(n)))
            .filter(|n| lt.node(*n).is_some_and(|n| n.kind.is_switch()))
            .map(name)
            .collect();
        let vlan = s.ends.iter().find_map(|&(l, n, v)| {
            v.or_else(|| {
                let (_, peer) = lt.link(l)?.ends_for(n)?;
                match peer.iface.vlan {
                    crate::model::VlanMode::Access(x) => Some(x),
                    _ => None,
                }
            })
        });
        let vlan_name = vlan.and_then(|v| lt.nodes.iter().find_map(|n| n.switch.vlan_names.get(&v).cloned()));
        let mut title = if router_link {
            format!("{} - {}", name(routers[0]), name(routers[1]))
        } else if !switches.is_empty() {
            switches.into_iter().collect::<Vec<_>>().join(", ")
        } else {
            let all: Vec<String> = nodes.iter().map(|n| name(*n)).collect();
            all.join(" - ")
        };
        match (vlan, vlan_name) {
            (_, Some(n)) => title = format!("{n} ({title})"),
            (Some(v), None) => title = format!("VLAN {v} ({title})"),
            _ => {}
        }
        let mut keys: Vec<String> = s
            .ends
            .iter()
            .map(|&(l, n, v)| format!("{l}.{n}.{}", v.unwrap_or(0)))
            .collect();
        keys.sort();
        let wanted = if router_link {
            2
        } else if dhcp_server {
            devices + 50
        } else {
            (devices * 2).max(10)
        };
        out.push(Seg {
            key: keys.swap_remove(0),
            name: title,
            router_link,
            loopback: false,
            vlan,
            old,
            old6,
            external: s.ends.iter().any(|&(l, n, _)| {
                lt.link(l)
                    .and_then(|l| lt.node(l.other(n)))
                    .is_some_and(|n| n.kind == NodeKind::External)
            }),
            ends: s.ends,
            router: (routers.len() == 1).then(|| name(routers[0])),
            nodes,
            devices,
            dhcp_clients,
            dhcp_server,
            wanted,
            nested: false,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.key.cmp(&b.key)));
    for (n, ip) in loopbacks(t) {
        out.push(Seg {
            key: format!("lo.{n}.{ip}"),
            name: trf(format!("Loopback {}", name(n))),
            router_link: false,
            loopback: true,
            vlan: None,
            old: Some(Net::new(ip, 32)),
            old6: None,
            ends: Vec::new(),
            nodes: BTreeSet::from([n]),
            devices: 1,
            dhcp_clients: 0,
            dhcp_server: false,
            wanted: 1,
            external: false,
            router: Some(name(n)),
            nested: false,
        });
    }
    let olds: Vec<Option<Net>> = out.iter().map(|s| s.old.filter(|_| !s.loopback)).collect();
    for s in out.iter_mut().filter(|s| !s.loopback) {
        let Some(a) = s.old else { continue };
        s.nested = olds.iter().flatten().any(|b| *b != a && b.overlaps(a));
    }
    out
}

/// Svaret till `natlabb_address_plan`.
pub fn mcp_reply(t: &Topology, nat: &str, link31: bool, gateway_last: bool) -> crate::control::Response {
    let made = parse_blocks(nat).and_then(|(nets, v6)| {
        plan(
            t,
            &Options {
                nets,
                v6,
                link31,
                gateway_last,
                ..Options::default()
            },
        )
    });
    match made {
        Ok(p) => crate::control::Response {
            ok: true,
            message: text(&p),
            data: json(&p),
        },
        Err(e) => crate::control::Response {
            ok: false,
            message: crate::i18n::trl(&e).into_owned(),
            ..Default::default()
        },
    }
}

/// Näten som de är i dag, för rapporten.
pub fn current(t: &Topology) -> Vec<Row> {
    let gateways = used_gateways(t);
    segments(t)
        .into_iter()
        .map(|seg| {
            let gateway = seg.old.and_then(|n| {
                gateways
                    .iter()
                    .copied()
                    .find(|g| n.contains(u32::from(*g)) && !seg.loopback)
            });
            let pool = t.nodes.iter().flat_map(|n| &n.ns.dhcp_servers).find_map(|d| {
                let a: Ipv4Addr = d.pool_start.trim().parse().ok()?;
                let b: Ipv4Addr = d.pool_end.trim().parse().ok()?;
                seg.old
                    .is_some_and(|n| n.contains(u32::from(a)))
                    .then_some((a, b))
            });
            let (net, net6, wanted) = (seg.old, seg.old6, seg.devices);
            Row {
                seg,
                locked: true,
                wanted,
                net,
                net6,
                gateway,
                pool,
            }
        })
        .collect()
}

// ---------------------------------------------------------------- planen

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options {
    /// Näten att dela upp.
    pub nets: Vec<Net>,
    /// IPv6-block (högst /64), t.ex. `2001:db8:10::/48`.
    pub v6: Option<(Ipv6Addr, u8)>,
    /// Gatewayen sist i nätet i stället för först.
    pub gateway_last: bool,
    /// /31 på routerlänkar i stället för /30.
    pub link31: bool,
    /// Lägg näten för en router intill varandra så att de går att slå ihop.
    pub group: bool,
    /// Lämna ett lika stort ledigt nät efter varje.
    pub gap: bool,
    /// "Plats för" per segment (nyckeln), annars förslaget.
    pub wanted: BTreeMap<String, u32>,
    /// Segment som behåller sina adresser.
    pub locked: BTreeSet<String>,
    /// Segment med befintliga gränssnitt som ändå ska bytas.
    pub unlocked: BTreeSet<String>,
}

impl Options {
    pub fn is_locked(&self, s: &Seg) -> bool {
        self.locked.contains(&s.key) || (s.locked_at_first() && !self.unlocked.contains(&s.key))
    }
}

/// IPv4-näten och IPv6-blocket att dela upp.
pub type Blocks = (Vec<Net>, Option<(Ipv6Addr, u8)>);

/// Läser blocken: ett eller flera IPv4-nät och högst ett IPv6-nät, med komma
/// eller mellanslag mellan.
pub fn parse_blocks(s: &str) -> Result<Blocks, String> {
    let mut nets = Vec::new();
    let mut v6 = None;
    for part in s.split([',', ' ', ';']).filter(|p| !p.is_empty()) {
        if part.contains(':') {
            let (ip, len) = part
                .split_once('/')
                .and_then(|(a, b)| Some((a.parse::<Ipv6Addr>().ok()?, b.parse::<u8>().ok()?)))
                .filter(|x| (16..=64).contains(&x.1))
                .ok_or_else(|| trf(format!("IPv6-blocket {part} ska vara t.ex. 2001:db8:10::/48.")))?;
            if v6.is_some() {
                return Err(tr("Ange högst ett IPv6-block.").into());
            }
            let m = u128::MAX << (128 - u32::from(len));
            v6 = Some((Ipv6Addr::from(u128::from(ip) & m), len));
        } else {
            let n = Net::parse(part)
                .filter(|n| (8..=30).contains(&n.len))
                .ok_or_else(|| trf(format!("Nätet {part} ska vara t.ex. 10.10.0.0/16 (/8 till /30).")))?;
            if nets.iter().any(|o: &Net| o.overlaps(n)) {
                return Err(trf(format!("Nätet {n} överlappar ett annat av näten.")));
            }
            nets.push(n);
        }
    }
    if nets.is_empty() {
        return Err(tr("Ange ett nät att dela upp, t.ex. 10.10.0.0/16.").into());
    }
    Ok((nets, v6))
}

/// En rad i planen.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub seg: Seg,
    pub locked: bool,
    pub wanted: u32,
    pub net: Option<Net>,
    pub net6: Option<(Ipv6Addr, u8)>,
    pub gateway: Option<Ipv4Addr>,
    pub pool: Option<(Ipv4Addr, Ipv4Addr)>,
}

impl Row {
    pub fn usable(&self) -> u32 {
        self.net.map_or(0, Net::usable)
    }
}

/// En ändring i ritningen.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub place: String,
    pub old: String,
    pub new: String,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub rows: Vec<Row>,
    pub blocks: Vec<Net>,
    /// Det som är ledigt i blocken.
    pub free: Vec<Net>,
    pub changes: Vec<Change>,
    /// Det som måste ses över för hand.
    pub review: Vec<String>,
    /// Ritningen med de nya adresserna.
    pub result: Topology,
}

impl Plan {
    /// Andelen outnyttjade adresser i de utdelade näten, i procent.
    pub fn waste(&self) -> u32 {
        let (mut used, mut total) = (0u64, 0u64);
        for r in self.rows.iter().filter(|r| !r.locked) {
            if let Some(n) = r.net {
                used += u64::from(r.seg.devices);
                total += u64::from(n.usable());
            }
        }
        (100 * total.saturating_sub(used)).checked_div(total).unwrap_or(0) as u32
    }
}

/// Prefixlängden för ett segment med plats för `need` adresser.
fn length(s: &Seg, need: u32, link31: bool) -> u8 {
    if s.loopback {
        return 32;
    }
    if s.router_link && need <= 2 {
        return if link31 { 31 } else { 30 };
    }
    let mut len = 30u8;
    while len > 1 && (Net { base: 0, len }).usable() < need {
        len -= 1;
    }
    len
}

/// Ledigt utrymme som sorterade intervall `[start, slut]`.
#[derive(Clone)]
struct Free(Vec<(u64, u64)>);

impl Free {
    fn new(blocks: &[Net]) -> Free {
        let mut v: Vec<_> = blocks
            .iter()
            .map(|b| (u64::from(b.base), u64::from(b.last())))
            .collect();
        v.sort_unstable();
        Free(v)
    }

    fn remove(&mut self, n: Net) {
        let (a, b) = (u64::from(n.base), u64::from(n.last()));
        let mut out = Vec::new();
        for &(x, y) in &self.0 {
            if b < x || a > y {
                out.push((x, y));
                continue;
            }
            if x < a {
                out.push((x, a - 1));
            }
            if b < y {
                out.push((b + 1, y));
            }
        }
        self.0 = out;
    }

    /// Första lediga, rätt justerade nätet med längden `len`.
    fn take(&mut self, len: u8) -> Option<Net> {
        let size = 1u64 << (32 - u32::from(len));
        let at = self.0.iter().find_map(|&(x, y)| {
            let start = x.div_ceil(size) * size;
            (start + size - 1 <= y).then_some(start)
        })?;
        let n = Net { base: at as u32, len };
        self.remove(n);
        Some(n)
    }

    /// Som nät, störst möjliga justerade bitar.
    fn nets(&self) -> Vec<Net> {
        let mut out = Vec::new();
        for &(mut x, y) in &self.0 {
            while x <= y {
                let mut len = 32u8;
                while len > 0 {
                    let size = 1u64 << (33 - u32::from(len));
                    if x % size != 0 || x + size - 1 > y {
                        break;
                    }
                    len -= 1;
                }
                out.push(Net { base: x as u32, len });
                x += 1u64 << (32 - u32::from(len));
            }
        }
        out
    }
}

/// Ger varje segment utan lås ett nät. `Err` med en begriplig förklaring.
fn allocate(rows: &mut [Row], o: &Options, reserved: &[Net]) -> Result<Vec<Net>, String> {
    let mut free = Free::new(&o.nets);
    for r in reserved {
        free.remove(*r);
    }
    // Segment med samma gamla nät (som i VRF:er och bakom NAT) får samma nya.
    let mut first_with: HashMap<Net, usize> = HashMap::new();
    let mut alias: HashMap<usize, usize> = HashMap::new();
    let mut todo: Vec<usize> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        if r.locked {
            continue;
        }
        match r.seg.old.filter(|_| !r.seg.loopback) {
            Some(old) => match first_with.get(&old) {
                Some(&f) => {
                    alias.insert(i, f);
                }
                None => {
                    first_with.insert(old, i);
                    todo.push(i);
                }
            },
            None => todo.push(i),
        }
    }
    let mut need: HashMap<usize, u32> = todo
        .iter()
        .map(|&i| (i, rows[i].wanted.max(rows[i].seg.devices)))
        .collect();
    for (&i, &f) in &alias {
        let n = rows[i].wanted.max(rows[i].seg.devices);
        need.entry(f).and_modify(|x| *x = (*x).max(n));
    }
    let len: HashMap<usize, u8> = todo
        .iter()
        .map(|&i| (i, length(&rows[i].seg, need[&i], o.link31)))
        .collect();
    // Störst först: då blir näten rätt justerade utan hål.
    todo.sort_by_key(|i| (len[i], *i));

    let place = |free: &mut Free, rows: &mut [Row], order: &[usize]| -> Result<(), String> {
        for &i in order {
            let Some(net) = free.take(len[&i]) else {
                return Err(trf(format!(
                    "Det får inte plats: {} behöver ett /{} och det finns inget ledigt så stort i blocket. Ange ett större nät eller minska plats för.",
                    rows[i].seg.name, len[&i]
                )));
            };
            rows[i].net = Some(net);
            if o.gap && !rows[i].seg.loopback && free.take(len[&i]).is_none() {
                return Err(
                    tr("Det får inte plats med ett ledigt nät efter varje. Ange ett större nät.").into(),
                );
            }
        }
        Ok(())
    };

    let mut grouped_ok = false;
    if o.group {
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &i in &todo {
            let key = match &rows[i].seg.router {
                Some(r) if !rows[i].seg.loopback => r.clone(),
                _ => String::new(),
            };
            groups.entry(key).or_default().push(i);
        }
        let mut groups: Vec<(u8, String, Vec<usize>)> = groups
            .into_iter()
            .map(|(k, v)| {
                let total: u64 = v
                    .iter()
                    .map(|i| (1u64 << (32 - u32::from(len[i]))) * if o.gap { 2 } else { 1 })
                    .sum();
                let glen = 32 - total.next_power_of_two().trailing_zeros() as u8;
                (glen, k, v)
            })
            .collect();
        groups.sort();
        let mut trial = free.clone();
        let mut ok = true;
        let mut nets = Vec::new();
        for (glen, key, v) in &groups {
            let space = (!key.is_empty()).then(|| trial.take(*glen)).flatten();
            let mut inner = match space {
                Some(s) => Free::new(&[s]),
                None if key.is_empty() => trial.clone(),
                None => {
                    ok = false;
                    break;
                }
            };
            let mut copy = rows.to_vec();
            if place(&mut inner, &mut copy, v).is_err() {
                ok = false;
                break;
            }
            for &i in v {
                nets.push((i, copy[i].net));
            }
            if space.is_none() {
                trial = inner;
            }
        }
        if ok {
            for (i, n) in nets {
                rows[i].net = n;
            }
            free = trial;
            grouped_ok = true;
        }
    }
    if !grouped_ok {
        place(&mut free, rows, &todo)?;
    }
    for (i, f) in alias {
        rows[i].net = rows[f].net;
    }
    for r in rows.iter_mut().filter(|r| r.locked) {
        r.net = r.seg.old;
        r.net6 = r.seg.old6;
    }
    Ok(free.nets())
}

/// (segmentets noder, gammalt nät, nytt nät, adresserna i det)
type Moved = (BTreeSet<NodeId>, Net, Net, HashMap<u32, u32>);
type Moved6 = (BTreeSet<NodeId>, Ipv6Addr, Ipv6Addr, HashMap<u128, u128>);
/// Adresserna (gammal till ny) och de gränssnitt som får en adress de inte hade.
type Placed = (HashMap<u32, u32>, Vec<(NodeId, LinkId, Option<u16>, u32)>);

/// Vad varje gammal adress och gammalt nät blir.
#[derive(Default)]
struct Map {
    segs: Vec<Moved>,
    v6: Vec<Moved6>,
    /// Adresser och nät som finns kvar i ritningen och inte ska slås ihop bort.
    untouched: Vec<Net>,
}

/// Utfallet för en adress: ändrad, orörd eller osäker.
enum To<T> {
    New(T),
    Keep,
    Unsure,
}

fn one<T: PartialEq + Copy>(mut hits: impl Iterator<Item = T>) -> To<T> {
    let Some(first) = hits.next() else { return To::Keep };
    if hits.all(|h| h == first) {
        To::New(first)
    } else {
        To::Unsure
    }
}

impl Map {
    /// De segment som innehåller `ip`: enhetens egna om den har några.
    fn candidates(&self, ip: u32, node: Option<NodeId>) -> Vec<usize> {
        let all: Vec<usize> = (0..self.segs.len())
            .filter(|&i| self.segs[i].1.contains(ip))
            .collect();
        let mine: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&i| node.is_some_and(|n| self.segs[i].0.contains(&n)))
            .collect();
        if mine.is_empty() { all } else { mine }
    }

    fn host(&self, ip: Ipv4Addr, node: Option<NodeId>) -> To<(u32, u8)> {
        let v = u32::from(ip);
        let hits = self.candidates(v, node);
        if hits.is_empty() {
            return To::Keep;
        }
        let mapped: Vec<Option<(u32, u8)>> = hits
            .iter()
            .map(|&i| {
                let (_, old, new, hosts) = &self.segs[i];
                let to = hosts.get(&v).copied().or_else(|| {
                    if v == old.base && old.len < 31 {
                        Some(new.base)
                    } else if v == old.last() && old.len < 31 {
                        Some(new.last())
                    } else {
                        None
                    }
                });
                to.map(|x| (x, new.len))
            })
            .collect();
        match one(mapped.into_iter()) {
            To::New(Some(x)) => To::New(x),
            _ => To::Unsure,
        }
    }

    /// `ip/len` i ett fält: en adress med prefix eller ett nät.
    fn cidr(&self, ip: Ipv4Addr, len: u8, node: Option<NodeId>) -> To<(u32, u8)> {
        if len == 0 {
            return To::Keep;
        }
        let net = Net::new(ip, len);
        let v = u32::from(ip);
        // Ett helt segments nät.
        let exact: Vec<usize> = self
            .candidates(v, node)
            .into_iter()
            .filter(|&i| self.segs[i].1 == net)
            .collect();
        if v == net.base && len < 31 {
            if !exact.is_empty() {
                return match one(exact.iter().map(|&i| self.segs[i].2)) {
                    To::New(n) => To::New((n.base, n.len)),
                    _ => To::Unsure,
                };
            }
        } else {
            // En enhets adress med nätets prefix (eller /32).
            let hit = self
                .candidates(v, node)
                .into_iter()
                .any(|i| self.segs[i].1.len == len || len == 32);
            return match self.host(ip, node) {
                To::New((a, l)) if hit => To::New((a, if len == 32 { 32 } else { l })),
                To::Keep => To::Keep,
                _ => To::Unsure,
            };
        }
        let inside: Vec<&Moved> = self.segs.iter().filter(|s| net.covers(s.1)).collect();
        if inside.is_empty() {
            return if self.segs.iter().any(|s| s.1.covers(net)) {
                // En del av ett nät, t.ex. ett halvt: går inte att översätta.
                if len == 32 {
                    match self.host(ip, node) {
                        To::New((a, _)) => To::New((a, 32)),
                        _ => To::Unsure,
                    }
                } else {
                    To::Unsure
                }
            } else {
                To::Keep
            };
        }
        // Ett större nät: går att byta om de nya näten går att slå ihop utan att
        // ta med något annat, och inget annat i ritningen ligger i det gamla.
        if self.untouched.iter().any(|u| net.covers(*u)) {
            return To::Unsure;
        }
        let mut sum = inside[0].2;
        for s in &inside {
            while !sum.covers(s.2) {
                sum = Net::new(Ipv4Addr::from(sum.base), sum.len - 1);
            }
        }
        let foreign = self.segs.iter().any(|s| !net.covers(s.1) && sum.overlaps(s.2));
        if foreign || self.untouched.iter().any(|u| sum.overlaps(*u)) {
            To::Unsure
        } else {
            To::New((sum.base, sum.len))
        }
    }

    fn v6(&self, ip: Ipv6Addr, len: Option<u8>, node: Option<NodeId>) -> To<Ipv6Addr> {
        let v = u128::from(ip);
        let m = u128::MAX << 64;
        let all: Vec<_> = self.v6.iter().filter(|s| v & m == u128::from(s.1) & m).collect();
        let mine: Vec<_> = all
            .iter()
            .copied()
            .filter(|s| node.is_some_and(|n| s.0.contains(&n)))
            .collect();
        let hits = if mine.is_empty() { all } else { mine };
        if hits.is_empty() {
            let cover = len.filter(|l| *l < 64).is_some_and(|l| {
                let m = u128::MAX.checked_shl(128 - u32::from(l)).unwrap_or(0);
                l > 0 && self.v6.iter().any(|s| u128::from(s.1) & m == v & m)
            });
            return if cover { To::Unsure } else { To::Keep };
        }
        let mapped = hits.iter().map(|s| {
            if v == u128::from(s.1) & m && len == Some(64) {
                Some(s.2)
            } else {
                s.3.get(&v).map(|x| Ipv6Addr::from(*x))
            }
        });
        match one(mapped) {
            To::New(Some(x)) => To::New(x),
            _ => To::Unsure,
        }
    }
}

/// Fält som bara är fri text: de ändras inte, men listas om de nämner en
/// gammal adress.
const FREE_TEXT: [&str; 7] = [
    "notes",
    "description",
    "page",
    "sql",
    "extra_args",
    "command",
    "cmdline",
];

/// Fält som aldrig rörs.
fn skipped(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password",
        "secret",
        "psk",
        "community",
        "private",
        "name",
        "machines",
        "local_address",
        "public_ip",
    ]
    .iter()
    .any(|s| k.contains(s))
        && k != "domain_name"
}

/// Vad fältet heter för användaren.
fn label(key: &str) -> Option<&'static str> {
    Some(match key {
        "addrs" => "adress",
        "gateway" | "gateway6" => "gateway",
        "pool_start" | "pool_end" => "DHCP-område",
        "dest" => "statisk rutt",
        "via" => "nästa hopp",
        "networks" => "annonserat nät",
        "address" => "adress",
        "local" | "remote" => "tunnelände",
        "neighbors" | "peers" => "granne",
        "vpn_networks" => "VPN-nät",
        "allowed_networks" => "tillåtet nät",
        "source" | "destination" | "src" | "dst" => "regel",
        "nft" => "brandväggsregler",
        "server" => "server",
        "nameservers" | "dns" | "forwarders" => "DNS-server",
        "value" => "DNS-post",
        "to" => "portvidarebefordran",
        "tests" => "labbtest",
        _ => return None,
    })
}

struct Walker<'a> {
    map: &'a Map,
    t: &'a Topology,
    changes: Vec<Change>,
    review: BTreeSet<String>,
}

impl Walker<'_> {
    fn place(&self, node: Option<NodeId>, path: &[String]) -> String {
        let who = node.and_then(|n| self.t.node(n)).map(|n| n.name.clone());
        let field = path
            .iter()
            .rev()
            .find(|p| {
                p.parse::<usize>().is_err() && !["ip", "wild", "len", "a", "b", "iface"].contains(&p.as_str())
            })
            .map_or("", String::as_str);
        let what = label(field).map_or_else(|| field.to_string(), |l| tr(l).to_string());
        match who {
            Some(w) => format!("{w}: {what}"),
            None if path.first().is_some_and(|p| p == "tests") => tr("Labbtest").into(),
            None => what,
        }
    }

    fn unsure(&mut self, node: Option<NodeId>, path: &[String], old: &str) {
        let place = self.place(node, path);
        self.review.insert(trf(format!(
            "{place}: {old} kunde inte översättas säkert och är orörd."
        )));
    }

    fn change(&mut self, node: Option<NodeId>, path: &[String], old: &str, new: &str) {
        if old != new {
            self.changes.push(Change {
                place: self.place(node, path),
                old: old.to_string(),
                new: new.to_string(),
            });
        }
    }

    /// En adress eller ett nät i ett stycke av en sträng.
    fn token(&mut self, tok: &str, node: Option<NodeId>) -> To<String> {
        let v4 = |x: u32| Ipv4Addr::from(x);
        if let Some((ip, len)) = tok.split_once('/') {
            let Ok(len) = len.parse::<u8>() else {
                return To::Keep;
            };
            if let Ok(a) = ip.parse::<Ipv4Addr>() {
                return match self.map.cidr(a, len.min(32), node) {
                    To::New((x, l)) => To::New(format!("{}/{l}", v4(x))),
                    To::Keep => To::Keep,
                    To::Unsure => To::Unsure,
                };
            }
            if let Ok(a) = ip.parse::<Ipv6Addr>() {
                return match self.map.v6(a, Some(len), node) {
                    To::New(x) => To::New(format!("{x}/{len}")),
                    To::Keep => To::Keep,
                    To::Unsure => To::Unsure,
                };
            }
            return To::Keep;
        }
        if let Ok(a) = tok.parse::<Ipv4Addr>() {
            return match self.map.host(a, node) {
                To::New((x, _)) => To::New(v4(x).to_string()),
                To::Keep => To::Keep,
                To::Unsure => To::Unsure,
            };
        }
        if let Ok(a) = tok.parse::<Ipv6Addr>() {
            return match self.map.v6(a, None, node) {
                To::New(x) => To::New(x.to_string()),
                To::Keep => To::Keep,
                To::Unsure => To::Unsure,
            };
        }
        // `10.0.0.1:80`.
        if let Some((ip, port)) = tok.rsplit_once(':')
            && ip.parse::<Ipv4Addr>().is_ok()
            && port.parse::<u16>().is_ok()
        {
            return match self.token(ip, node) {
                To::New(x) => To::New(format!("{x}:{port}")),
                other => other,
            };
        }
        To::Keep
    }

    /// Byter adresserna i en sträng. Returnerar (ny sträng, osäkra stycken).
    fn text(&mut self, s: &str, node: Option<NodeId>) -> (String, Vec<String>) {
        let part = |c: char| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/');
        let mut out = String::new();
        let mut unsure = Vec::new();
        let mut rest = s;
        while !rest.is_empty() {
            let start = rest.find(part).unwrap_or(rest.len());
            out.push_str(&rest[..start]);
            rest = &rest[start..];
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            let (run, after) = rest.split_at(end);
            rest = after;
            let tok = run.trim_end_matches(['.', '/']).trim_end_matches(':');
            let tok = if tok.ends_with(':') || run.ends_with("::") {
                run
            } else {
                tok
            };
            let tail = &run[tok.len()..];
            match self.token(tok, node) {
                To::New(x) => out.push_str(&x),
                To::Keep => out.push_str(tok),
                To::Unsure => {
                    unsure.push(tok.to_string());
                    out.push_str(tok);
                }
            }
            out.push_str(tail);
        }
        (out, unsure)
    }

    /// Ett objekt `{ip, wild}` (access-lista) eller `{ip, len}` (IPv6-lista).
    fn acl(&mut self, m: &mut serde_json::Map<String, Value>, node: Option<NodeId>, path: &[String]) {
        let Some(ip) = m.get("ip").and_then(Value::as_str).map(str::to_string) else {
            return;
        };
        if let (Ok(a), Some(w)) = (
            ip.parse::<Ipv4Addr>(),
            m.get("wild")
                .and_then(Value::as_str)
                .and_then(|w| w.parse::<Ipv4Addr>().ok()),
        ) {
            let w = u32::from(w);
            if w == u32::MAX {
                return;
            }
            let old = format!("{ip} {}", Ipv4Addr::from(w));
            if w == 0 {
                match self.map.host(a, node) {
                    To::New((x, _)) => {
                        let new = Ipv4Addr::from(x).to_string();
                        self.change(node, path, &ip, &new);
                        m.insert("ip".into(), new.into());
                    }
                    To::Unsure => self.unsure(node, path, &ip),
                    To::Keep => {}
                }
            } else if w & w.wrapping_add(1) == 0 {
                let len = w.leading_zeros() as u8;
                match self.map.cidr(Net::new(a, len).base.into(), len, node) {
                    To::New((x, l)) => {
                        let ip = Ipv4Addr::from(x).to_string();
                        let wild = Ipv4Addr::from(!mask(l)).to_string();
                        self.change(node, path, &old, &format!("{ip} {wild}"));
                        m.insert("ip".into(), ip.into());
                        m.insert("wild".into(), wild.into());
                    }
                    To::Unsure => self.unsure(node, path, &old),
                    To::Keep => {}
                }
            } else if self.map.segs.iter().any(|s| s.1.contains(u32::from(a))) {
                self.unsure(node, path, &old);
            }
        } else if let (Ok(a), Some(len)) = (ip.parse::<Ipv6Addr>(), m.get("len").and_then(Value::as_u64)) {
            let len = len.min(128) as u8;
            if len == 0 {
                return;
            }
            match self.map.v6(a, Some(len), node) {
                To::New(x) => {
                    self.change(node, path, &ip, &x.to_string());
                    m.insert("ip".into(), x.to_string().into());
                }
                To::Unsure => self.unsure(node, path, &format!("{ip}/{len}")),
                To::Keep => {}
            }
        }
    }

    fn walk(&mut self, v: &mut Value, node: Option<NodeId>, path: &mut Vec<String>) {
        match v {
            Value::String(s) => {
                let free = path.iter().any(|p| FREE_TEXT.contains(&p.as_str()));
                let (new, unsure) = self.text(s, node);
                if free {
                    if new != *s || !unsure.is_empty() {
                        let place = self.place(node, path);
                        self.review.insert(trf(format!(
                            "{place}: fri text som nämner en gammal adress. Den är orörd."
                        )));
                    }
                    return;
                }
                for u in unsure {
                    self.unsure(node, path, &u);
                }
                if new != *s {
                    // Flerradiga fält visas rad för rad.
                    if s.contains('\n') {
                        for (a, b) in s.lines().zip(new.lines()) {
                            self.change(node, path, a.trim(), b.trim());
                        }
                    } else {
                        self.change(node, path, s, &new);
                    }
                    *s = new;
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter_mut().enumerate() {
                    path.push(i.to_string());
                    self.walk(x, node, path);
                    path.pop();
                }
            }
            Value::Object(m) => {
                if m.contains_key("ip") && (m.contains_key("wild") || m.contains_key("len")) {
                    self.acl(m, node, path);
                    return;
                }
                let keys: Vec<String> = m.keys().cloned().collect();
                for k in keys {
                    if skipped(&k) {
                        continue;
                    }
                    let Some(x) = m.get_mut(&k) else { continue };
                    path.push(k);
                    self.walk(x, node, path);
                    path.pop();
                }
            }
            _ => {}
        }
    }

    /// Går igenom ritningen med rätt enhet för varje del.
    fn topology(&mut self, v: &mut Value) {
        let Value::Object(top) = v else { return };
        let keys: Vec<String> = top.keys().cloned().collect();
        for k in keys {
            if skipped(&k) {
                continue;
            }
            let Some(x) = top.get_mut(&k) else { continue };
            let mut path = vec![k.clone()];
            match (k.as_str(), x) {
                ("nodes", Value::Array(nodes)) => {
                    for (i, n) in nodes.iter_mut().enumerate() {
                        let id = self.t.nodes.get(i).map(|n| n.id);
                        path.push(i.to_string());
                        self.walk(n, id, &mut path);
                        path.pop();
                    }
                }
                ("links", Value::Array(links)) => {
                    for (i, l) in links.iter_mut().enumerate() {
                        for side in ["a", "b"] {
                            let id = self
                                .t
                                .links
                                .get(i)
                                .map(|l| if side == "a" { l.a.node } else { l.b.node });
                            if let Some(ep) = l.get_mut(side) {
                                path.push(side.into());
                                self.walk(ep, id, &mut path);
                                path.pop();
                            }
                        }
                    }
                }
                (_, x) => self.walk(x, None, &mut path),
            }
        }
    }
}

/// En sammanfattad statisk rutt (t.ex. 10.2.0.0/16) vars nya nät inte går att
/// slå ihop blir en rutt per nytt nät. Nästa hopp översätts sedan av genomgången.
fn expand_routes(map: &Map, t: &mut Topology) -> Vec<Change> {
    let mut changes = Vec::new();
    for n in &mut t.nodes {
        let mut out = Vec::new();
        for r in std::mem::take(&mut n.ns.routes) {
            let wide = Net::parse(&r.dest).filter(|d| d.len > 0).filter(|d| {
                matches!(map.cidr(Ipv4Addr::from(d.base), d.len, Some(n.id)), To::Unsure)
                    && !map.untouched.iter().any(|u| d.covers(*u))
                    && map.segs.iter().any(|s| d.covers(s.1))
            });
            let Some(wide) = wide else {
                out.push(r);
                continue;
            };
            let mut nets: Vec<Net> = map
                .segs
                .iter()
                .filter(|s| wide.covers(s.1))
                .map(|s| s.2)
                .collect();
            nets.sort();
            nets.dedup();
            // Skriv dem som inte kan översättas igen (de ligger i de nya
            // näten och rörs därför inte om blocket inte överlappar de gamla).
            for net in &nets {
                let mut x = r.clone();
                x.dest = net.to_string();
                out.push(x);
            }
            let new: Vec<String> = nets.iter().map(ToString::to_string).collect();
            changes.push(Change {
                place: format!("{}: {}", n.name, tr("statisk rutt")),
                old: r.dest.clone(),
                new: new.join(", "),
            });
        }
        n.ns.routes = out;
    }
    changes
}

/// Adresser och nät i ritningen som inte ligger i något segment som byts: de
/// får inte hamna i de nya näten.
fn untouched(t: &Topology, replaced: &[Net]) -> Vec<Net> {
    fn strings<'a>(v: &'a Value, key: &str, out: &mut Vec<&'a str>) {
        match v {
            Value::String(s) if !FREE_TEXT.contains(&key) => out.push(s),
            Value::Array(a) => a.iter().for_each(|x| strings(x, key, out)),
            Value::Object(m) => m
                .iter()
                .filter(|(k, _)| !skipped(k))
                .for_each(|(k, x)| strings(x, k, out)),
            _ => {}
        }
    }
    let v = serde_json::to_value(t).unwrap_or_default();
    let mut all = Vec::new();
    strings(&v, "", &mut all);
    let mut out = BTreeSet::new();
    for s in all {
        for tok in s.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == '/')) {
            let net = Net::parse(tok).or_else(|| tok.parse().ok().map(|a: Ipv4Addr| Net::new(a, 32)));
            let Some(net) = net else { continue };
            if net.len < 8 || net.base == 0 {
                continue;
            }
            if replaced.iter().any(|r| r.overlaps(net)) {
                continue;
            }
            out.insert(net);
        }
    }
    out.into_iter().collect()
}

/// Adresserna i ett segment i det nya nätet: gammal adress till ny, och
/// gatewayen. Ordningen är gateway, routrar, servrar och sedan klienter.
fn place_hosts(
    t: &Topology,
    lt: &Topology,
    seg: &Seg,
    new: Net,
    gateway_last: bool,
    gateways: &BTreeSet<Ipv4Addr>,
) -> Placed {
    let Some(old) = seg.old else {
        // Inga adresser än: routrar först, sedan servrar och klienter.
        let mut ends = seg.ends.clone();
        ends.sort_by_key(|&(l, n, v)| (rank_node(t, n), n, l, v));
        let mut out = Vec::new();
        let (lo, hi) = new.hosts();
        let (mut low, mut high) = (u64::from(lo), u64::from(hi));
        for (l, n, v) in ends {
            let dhcp = lt
                .link(l)
                .and_then(|l| l.ends_for(n))
                .is_some_and(|(e, _)| v.is_none() && e.iface.dhcp);
            if dhcp || no_address_wanted(lt, l, n, v) {
                continue;
            }
            let at = if gateway_last && rank_node(t, n) == 1 {
                high -= 1;
                high + 1
            } else {
                low += 1;
                low - 1
            };
            out.push((n, l, v, at as u32));
        }
        return (HashMap::new(), out);
    };
    // (rang, gammal adress)
    let mut hosts: BTreeMap<u32, u8> = BTreeMap::new();
    let mut add = |ip: Ipv4Addr, rank: u8| {
        let v = u32::from(ip);
        if old.contains(v) {
            let rank = if gateways.contains(&ip) { 0 } else { rank };
            hosts.entry(v).and_modify(|r| *r = (*r).min(rank)).or_insert(rank);
        }
    };
    for &(l, n, v) in &seg.ends {
        for a in addressing::end_addrs_vid(lt, l, n, v) {
            if let Some(Ok(ip)) = a.split('/').next().map(str::parse) {
                add(ip, rank_node(t, n));
            }
        }
    }
    for (n, ip) in virtual_v4(t) {
        if n == 0 || seg.nodes.contains(&n) {
            add(ip, 0);
        }
    }
    if seg.loopback {
        add(Ipv4Addr::from(old.base), 1);
    }
    let mut order: Vec<(u8, u32)> = hosts.iter().map(|(a, r)| (*r, *a)).collect();
    order.sort_unstable();
    let (lo, hi) = new.hosts();
    let (mut low, mut high) = (u64::from(lo), u64::from(hi));
    let mut map = HashMap::new();
    for (rank, ip) in order {
        let at = if gateway_last && rank <= 1 && new.len < 31 {
            high -= 1;
            high + 1
        } else {
            low += 1;
            low - 1
        };
        map.insert(ip, at as u32);
    }
    (map, Vec::new())
}

/// 1 = router, 2 = server, 3 = klient.
fn rank_node(t: &Topology, n: NodeId) -> u8 {
    if is_router(t, n) {
        1
    } else if t.node(n).is_some_and(|n| !n.ns.services.is_empty()) {
        2
    } else {
        3
    }
}

/// Adresser som enheterna använder som gateway eller nästa hopp.
fn used_gateways(t: &Topology) -> BTreeSet<Ipv4Addr> {
    let mut out = BTreeSet::new();
    for n in &t.nodes {
        out.extend(n.ns.gateway.trim().parse::<Ipv4Addr>());
        out.extend(n.vm.gateway.trim().parse::<Ipv4Addr>());
        out.extend(
            n.ns.dhcp_servers
                .iter()
                .filter_map(|d| d.gateway.trim().parse::<Ipv4Addr>().ok()),
        );
    }
    out
}

/// Beräknar planen. Ritningen ändras inte; resultatet finns i [`Plan::result`].
pub fn plan(t: &Topology, o: &Options) -> Result<Plan, String> {
    let segs = segments(t);
    if segs.is_empty() {
        return Err(tr("Ritningen har inga nät att adressera.").into());
    }
    let mut rows: Vec<Row> = segs
        .into_iter()
        .map(|seg| {
            let locked = o.is_locked(&seg);
            let wanted = o.wanted.get(&seg.key).copied().unwrap_or(seg.wanted).min(1 << 22);
            Row {
                seg,
                locked,
                wanted,
                net: None,
                net6: None,
                gateway: None,
                pool: None,
            }
        })
        .collect();
    let replaced: Vec<Net> = rows
        .iter()
        .filter(|r| !r.locked)
        .filter_map(|r| r.seg.old)
        .collect();
    let keep = untouched(t, &replaced);
    // Det som är större än blocket (10.0.0.0/8 i en regel) reserverar inget.
    let mut reserved: Vec<Net> = keep
        .iter()
        .copied()
        .filter(|k| !o.nets.iter().any(|b| k.len <= b.len && k.covers(*b)))
        .collect();
    reserved.extend(rows.iter().filter(|r| r.locked).filter_map(|r| r.seg.old));
    let free = allocate(&mut rows, o, &reserved)?;

    let voice = crate::voip::analysis(t);
    let view = crate::nac::analysis(&voice);
    let logical = crate::bond::logical(&view);
    let lt: &Topology = &logical;
    let gateways = used_gateways(t);
    let mut review_first: Vec<String> = Vec::new();
    let mut map = Map {
        untouched: keep,
        ..Map::default()
    };
    // Adresser till ändar som inte har några än.
    let mut fresh: Vec<(NodeId, LinkId, Option<u16>, u32, u8)> = Vec::new();
    for r in rows.iter_mut() {
        let Some(new) = r.net else { continue };
        if r.locked {
            if let Some(old) = r.seg.old {
                let ids = assigned_hosts(t, lt, &r.seg, old);
                map.segs.push((
                    r.seg.nodes.clone(),
                    old,
                    old,
                    ids.iter().map(|a| (*a, *a)).collect(),
                ));
            }
            continue;
        }
        let (hosts, new_ends) = place_hosts(t, lt, &r.seg, new, o.gateway_last, &gateways);
        fresh.extend(new_ends.into_iter().map(|(n, l, v, a)| (n, l, v, a, new.len)));
        let router_addr = r
            .seg
            .old
            .and_then(|old| {
                gateways
                    .iter()
                    .find(|g| old.contains(u32::from(**g)))
                    .and_then(|g| hosts.get(&u32::from(*g)).copied())
            })
            .or_else(|| {
                let routers = hosts.values().copied();
                let has_router = r.seg.nodes.iter().any(|n| is_router(t, *n));
                has_router
                    .then(|| {
                        if o.gateway_last {
                            routers.max()
                        } else {
                            routers.min()
                        }
                    })
                    .flatten()
            })
            .or_else(|| {
                fresh
                    .iter()
                    .find(|f| r.seg.nodes.contains(&f.0) && is_router(t, f.0) && new.contains(f.3))
                    .map(|f| f.3)
            });
        r.gateway = router_addr.filter(|_| !r.seg.loopback).map(Ipv4Addr::from);
        if let Some(old) = r.seg.old {
            map.segs.push((r.seg.nodes.clone(), old, new, hosts));
        }
    }

    // IPv6: ett /64 per segment.
    if let Some((base, len)) = o.v6 {
        let count = 1u128 << u32::from((64 - len).min(63));
        for (i, r) in (0u128..).zip(rows.iter_mut().filter(|r| !r.locked && !r.seg.loopback)) {
            if i >= count {
                return Err(trf(format!("IPv6-blocket /{len} räcker inte till alla nät.")));
            }
            let net = Ipv6Addr::from(u128::from(base) + (i << 64));
            r.net6 = Some((net, 64));
            if let Some((old, _)) = r.seg.old6 {
                let hosts = old_v6(lt, &r.seg, old)
                    .into_iter()
                    .map(|a| (a, u128::from(net) + (a & u128::from(u64::MAX))))
                    .collect();
                map.v6.push((r.seg.nodes.clone(), old, net, hosts));
            }
        }
    }

    for r in rows.iter().filter(|r| r.seg.nested && r.locked) {
        review_first.push(trf(format!(
            "{}: nätet överlappar ett annat nät i ritningen och är därför låst.",
            r.seg.name
        )));
    }
    let mut walker = Walker {
        map: &map,
        t,
        changes: Vec::new(),
        review: BTreeSet::new(),
    };
    let mut split = t.clone();
    let expanded = expand_routes(&map, &mut split);
    let mut v = serde_json::to_value(&split).map_err(|e| e.to_string())?;
    walker.topology(&mut v);
    let mut result: Topology = serde_json::from_value(v).map_err(|e| e.to_string())?;
    let mut changes = walker.changes;
    let mut review = walker.review;
    review.extend(review_first);
    changes.extend(expanded);

    for (n, l, vid, a, len) in fresh {
        let addr = format!("{}/{len}", Ipv4Addr::from(a));
        add_address(t, &mut result, n, l, vid, addr, &mut changes);
    }
    gateways_for_new(&mut result, &rows, &mut changes);
    pools(t, &mut result, &mut rows, &mut changes, o.gateway_last)?;
    if o.v6.is_some() {
        add_v6(t, &mut result, &rows, &mut changes);
        review.insert(
            tr("IPv6: adresserna läggs in, men inga IPv6-rutter. Lägg egna rutter eller slå på ett routingprotokoll.")
                .into(),
        );
    }
    for n in &t.nodes {
        if (n.kind == NodeKind::Vm || n.kind.is_cloud())
            && result
                .node(n.id)
                .is_some_and(|r| r.vm.addrs != n.vm.addrs || r.azure != n.azure || r.aws != n.aws)
        {
            review.insert(trf(format!(
                "{}: ställ in de nya adresserna inne i den virtuella maskinen.",
                n.name
            )));
        }
    }
    changes.dedup();
    Ok(Plan {
        rows,
        blocks: o.nets.clone(),
        free,
        changes,
        review: review.into_iter().collect(),
        result,
    })
}

fn assigned_hosts(t: &Topology, lt: &Topology, seg: &Seg, old: Net) -> Vec<u32> {
    let mut out = Vec::new();
    for &(l, n, v) in &seg.ends {
        for a in addressing::end_addrs_vid(lt, l, n, v) {
            if let Some(Ok(ip)) = a.split('/').next().map(str::parse::<Ipv4Addr>) {
                out.push(u32::from(ip));
            }
        }
    }
    out.extend(virtual_v4(t).into_iter().map(|v| u32::from(v.1)));
    out.retain(|a| old.contains(*a));
    out
}

fn old_v6(lt: &Topology, seg: &Seg, old: Ipv6Addr) -> Vec<u128> {
    let mut out = Vec::new();
    let m = u128::MAX << 64;
    for &(l, n, v) in &seg.ends {
        for a in addressing::end_addrs_vid(lt, l, n, v) {
            if let Some(Ok(ip)) = a.split('/').next().map(str::parse::<Ipv6Addr>) {
                out.push(u128::from(ip));
            }
        }
    }
    for n in lt.nodes.iter().filter(|n| seg.nodes.contains(&n.id)) {
        for v in &n.ns.vrrp {
            if let Some((IpAddr::V6(ip), _)) = crate::vrrp::parse_address(&v.address) {
                out.push(u128::from(ip));
            }
        }
    }
    out.retain(|a| a & m == u128::from(old) & m);
    out
}

/// Lägger en adress på en ände (i den ursprungliga ritningens kabel).
fn add_address(
    t: &Topology,
    result: &mut Topology,
    node: NodeId,
    link: LinkId,
    vid: Option<u16>,
    addr: String,
    changes: &mut Vec<Change>,
) {
    let link = crate::bond::group_of(t, link).map_or(link, |g| g.primary());
    let Some(name) = t.node(node).map(|n| n.name.clone()) else {
        return;
    };
    let place = format!("{name}: {}", tr("adress"));
    let kind = t.node(node).map(|n| n.kind);
    let guest = t.node(node).is_some_and(|n| n.system().is_none());
    match kind {
        Some(NodeKind::Vm) if guest => {
            if let Some(n) = result.node_mut(node) {
                n.vm.addrs.push(addr.clone());
            }
        }
        Some(NodeKind::Azure | NodeKind::Aws) => {
            if let Some(addrs) = result.node_mut(node).and_then(|n| n.cloud_addrs_mut()) {
                addrs.push(addr.clone());
            }
        }
        _ => {
            let Some(l) = result.link_mut(link) else { return };
            let ep = if l.a.node == node { &mut l.a } else { &mut l.b };
            match vid {
                None => ep.iface.addrs.push(addr.clone()),
                Some(v) => match ep.iface.vlans.iter_mut().find(|s| s.vid == v) {
                    Some(s) => s.addrs.push(addr.clone()),
                    None => return,
                },
            }
        }
    }
    changes.push(Change {
        place,
        old: String::new(),
        new: addr,
    });
}

/// Datorer som just fått en adress och saknar gateway får segmentets.
fn gateways_for_new(result: &mut Topology, rows: &[Row], changes: &mut Vec<Change>) {
    for r in rows.iter().filter(|r| r.seg.old.is_none() && !r.locked) {
        let Some(gw) = r.gateway else { continue };
        for &n in &r.seg.nodes {
            let router = is_router(result, n);
            if let Some(node) = result.node_mut(n)
                && !router
                && matches!(node.kind, NodeKind::Pc | NodeKind::Container)
                && node.ns.gateway.is_empty()
                && node.ns.gateway6.is_empty()
            {
                node.ns.gateway = gw.to_string();
                changes.push(Change {
                    place: format!("{}: gateway", node.name),
                    old: String::new(),
                    new: gw.to_string(),
                });
            }
        }
    }
}

/// Nya DHCP-områden: efter de fasta adresserna och före en gateway sist.
fn pools(
    t: &Topology,
    result: &mut Topology,
    rows: &mut [Row],
    changes: &mut Vec<Change>,
    gateway_last: bool,
) -> Result<(), String> {
    for n in &t.nodes {
        for (i, d) in n.ns.dhcp_servers.iter().enumerate() {
            let Ok(start) = d.pool_start.trim().parse::<Ipv4Addr>() else {
                continue;
            };
            let start = u32::from(start);
            let Some(r) = rows
                .iter_mut()
                .find(|r| !r.locked && !r.seg.loopback && r.seg.old.is_some_and(|o| o.contains(start)))
            else {
                continue;
            };
            let Some(net) = r.net else { continue };
            let (lo, hi) = net.hosts();
            // Fasta adresser i det nya nätet.
            let mut used: Vec<u32> = Vec::new();
            for l in &result.links {
                for e in [&l.a, &l.b] {
                    let all = e
                        .iface
                        .addrs
                        .iter()
                        .chain(e.iface.vlans.iter().flat_map(|s| &s.addrs));
                    for a in all {
                        if let Some(Ok(ip)) = a.split('/').next().map(str::parse::<Ipv4Addr>)
                            && net.contains(u32::from(ip))
                        {
                            used.push(u32::from(ip));
                        }
                    }
                }
            }
            used.extend(
                virtual_v4(result)
                    .into_iter()
                    .map(|(_, ip)| u32::from(ip))
                    .filter(|ip| net.contains(*ip)),
            );
            let (low_used, high_used): (Vec<u32>, Vec<u32>) = used
                .iter()
                .partition(|a| !gateway_last || **a < lo + (hi - lo) / 2);
            let from = low_used.iter().max().map_or(lo, |m| m + 1);
            let to = high_used
                .iter()
                .filter(|_| gateway_last)
                .min()
                .map_or(hi, |m| m - 1);
            let room = (u64::from(to) + 1).saturating_sub(u64::from(from));
            if room < u64::from(r.seg.dhcp_clients.max(1)) {
                return Err(trf(format!(
                    "DHCP-området på {} får inte plats. Öka plats för.",
                    r.seg.name
                )));
            }
            // Lämna plats för fler fasta adresser om nätet är stort nog.
            let from = if room > 20 + u64::from(r.seg.dhcp_clients) {
                from.max(lo + 9)
            } else {
                from
            };
            let (a, b) = (Ipv4Addr::from(from), Ipv4Addr::from(to));
            r.pool = Some((a, b));
            if let Some(x) = result.node_mut(n.id).and_then(|x| x.ns.dhcp_servers.get_mut(i)) {
                // Genomgången kan redan ha skrivit om eller lämnat fälten.
                changes.retain(|c| {
                    !(c.place == format!("{}: {}", n.name, tr("DHCP-område"))
                        && (c.new == x.pool_start || c.new == x.pool_end))
                });
                changes.push(Change {
                    place: format!("{}: {}", n.name, tr("DHCP-område")),
                    old: format!("{} - {}", d.pool_start, d.pool_end),
                    new: format!("{a} - {b}"),
                });
                x.pool_start = a.to_string();
                x.pool_end = b.to_string();
            }
        }
    }
    Ok(())
}

/// IPv6-adresser på gränssnitt som inte hade några.
fn add_v6(t: &Topology, result: &mut Topology, rows: &[Row], changes: &mut Vec<Change>) {
    let voice = crate::voip::analysis(t);
    let view = crate::nac::analysis(&voice);
    let logical = crate::bond::logical(&view);
    let lt: &Topology = &logical;
    for r in rows.iter().filter(|r| !r.locked && r.seg.old6.is_none()) {
        let Some((net, _)) = r.net6 else { continue };
        let net = u128::from(net);
        let mut ends = r.seg.ends.clone();
        ends.sort_by_key(|&(l, n, v)| (rank_node(t, n), n, l, v));
        let (mut router, mut host) = (1u128, 16u128);
        let mut gw = None;
        for (l, n, v) in ends {
            let Some(node) = t.node(n) else { continue };
            if !matches!(node.kind, NodeKind::Pc | NodeKind::Router | NodeKind::Container)
                || !addressing::end_addrs_vid(lt, l, n, v)
                    .iter()
                    .all(|a| a.contains('.'))
            {
                continue;
            }
            let at = if is_router(t, n) {
                router += 1;
                router - 1
            } else {
                host += 1;
                host - 1
            };
            let a = Ipv6Addr::from(net + at);
            if is_router(t, n) && gw.is_none() {
                gw = Some(a);
            }
            add_address(t, result, n, l, v, format!("{a}/64"), changes);
            enable_v6(result, n, changes);
        }
        let Some(gw) = gw else { continue };
        for &n in &r.seg.nodes {
            if let Some(node) = result.node_mut(n)
                && matches!(node.kind, NodeKind::Pc | NodeKind::Container)
                && node.ns.gateway6.is_empty()
            {
                node.ns.gateway6 = gw.to_string();
                changes.push(Change {
                    place: format!("{}: gateway", node.name),
                    old: String::new(),
                    new: gw.to_string(),
                });
            }
        }
    }
}

fn enable_v6(result: &mut Topology, node: NodeId, changes: &mut Vec<Change>) {
    if let Some(n) = result.node_mut(node)
        && n.ns.disable_ipv6
    {
        n.ns.disable_ipv6 = false;
        changes.push(Change {
            place: format!("{}: IPv6", n.name),
            old: tr("avstängt").into(),
            new: tr("påslaget").into(),
        });
    }
}

// ---------------------------------------------------------------- utdata

/// Kolumnerna i tabellen och CSV-filen.
pub fn headers() -> [&'static str; 8] {
    [
        tr("Nät"),
        tr("Adresser"),
        tr("Mask"),
        tr("Gateway"),
        tr("Plats för"),
        tr("Enheter"),
        tr("Användbara"),
        tr("DHCP-område"),
    ]
}

/// En rad som text i samma ordning som [`headers`].
pub fn cells(r: &Row) -> [String; 8] {
    let net = match (r.net, r.net6) {
        (Some(a), Some((b, l))) => format!("{a}, {b}/{l}"),
        (Some(a), None) => a.to_string(),
        _ => String::new(),
    };
    [
        r.seg.name.clone(),
        net,
        r.net.map_or(String::new(), |n| calc(n).mask),
        r.gateway.map_or(String::new(), |g| g.to_string()),
        r.wanted.to_string(),
        r.seg.devices.to_string(),
        r.usable().to_string(),
        r.pool.map_or(String::new(), |(a, b)| format!("{a} - {b}")),
    ]
}

/// Planen som CSV (semikolon, som Excel på svenska vill ha).
pub fn csv(p: &Plan) -> String {
    let quote = |s: &str| {
        // Ett fält får aldrig tolkas som en formel i ett kalkylprogram.
        let s = if s.starts_with(['=', '+', '-', '@']) {
            format!("'{s}")
        } else {
            s.to_string()
        };
        format!("\"{}\"", s.replace('"', "\"\""))
    };
    let mut out = headers().map(quote).join(";");
    out.push('\n');
    for r in &p.rows {
        out.push_str(&cells(r).map(|c| quote(&c)).join(";"));
        out.push('\n');
    }
    out
}

/// Planen som JSON.
pub fn json(p: &Plan) -> Value {
    serde_json::json!({
        "nets": p.rows.iter().map(|r| serde_json::json!({
            "name": r.seg.name,
            "locked": r.locked,
            "net": r.net.map(|n| n.to_string()),
            "net6": r.net6.map(|(a, l)| format!("{a}/{l}")),
            "gateway": r.gateway.map(|g| g.to_string()),
            "wanted": r.wanted,
            "devices": r.seg.devices,
            "usable": r.usable(),
            "dhcp_pool": r.pool.map(|(a, b)| [a.to_string(), b.to_string()]),
        })).collect::<Vec<_>>(),
        "free": p.free.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "waste_percent": p.waste(),
        "changes": p.changes,
        "review": p.review,
    })
}

/// Planen som text.
pub fn text(p: &Plan) -> String {
    let mut o = String::new();
    for r in &p.rows {
        let c = cells(r);
        o.push_str(&format!("{}: {}", c[0], c[1]));
        if r.locked {
            o.push_str(tr(" (låst)"));
        }
        if !c[3].is_empty() {
            o.push_str(&format!(", gateway {}", c[3]));
        }
        o.push_str(&trf(format!(", {} av {} adresser", r.seg.devices, r.usable())));
        if !c[7].is_empty() {
            o.push_str(&trf(format!(", DHCP {}", c[7])));
        }
        o.push('\n');
    }
    let free: Vec<String> = p.free.iter().take(12).map(ToString::to_string).collect();
    if !free.is_empty() {
        o.push_str(&trf(format!("Ledigt: {}\n", free.join(", "))));
    }
    o.push_str(&trf(format!("\nÄndringar ({}):\n", p.changes.len())));
    for c in &p.changes {
        if c.old.is_empty() {
            o.push_str(&trf(format!("  {}: {} (ny)\n", c.place, c.new)));
        } else {
            o.push_str(&trf(format!("  {}: {} blir {}\n", c.place, c.old, c.new)));
        }
    }
    if !p.review.is_empty() {
        o.push_str(&trf(format!("\nSe över själv ({}):\n", p.review.len())));
        for r in &p.review {
            o.push_str(&format!("  {r}\n"));
        }
    }
    o
}

#[cfg(test)]
#[path = "adressplan_tests.rs"]
mod tests;
