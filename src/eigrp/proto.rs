//! EIGRP-paketen (RFC 7868), IPv4 med klassiska TLV:er. Utan nät.
//!
//! Autentisering stöds inte: RFC 7868 säger inte vad MD5-summan räknas över,
//! så den går inte att kontrollera mot texten. Paket med autentisering läses
//! inte annorlunda än andra.

use std::net::Ipv4Addr;

pub const OPC_UPDATE: u8 = 1;
pub const OPC_QUERY: u8 = 3;
pub const OPC_REPLY: u8 = 4;
pub const OPC_HELLO: u8 = 5;
pub const OPC_SIA_QUERY: u8 = 10;
pub const OPC_SIA_REPLY: u8 = 11;

pub const FLAG_INIT: u32 = 1;
pub const FLAG_CR: u32 = 2;
pub const FLAG_EOT: u32 = 8;

/// `Active`-biten i ruttens flaggor (bit 2).
pub const ROUTE_ACTIVE: u8 = 4;

/// Det längsta paket som läses.
pub const MAX_PACKET: usize = 2048;
/// Högst så många TLV:er och rutter i ett paket.
pub const MAX_TLVS: usize = 128;
pub const MAX_ROUTES: usize = 128;
/// Så många rutter skickas högst i ett paket (under en vanlig MTU).
pub const ROUTES_PER_PACKET: usize = 28;

/// Ett IPv4-nät. Adressen har bara nätdelen.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prefix {
    pub addr: Ipv4Addr,
    pub len: u8,
}

pub fn mask(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0)
}

impl Prefix {
    pub fn new(addr: Ipv4Addr, len: u8) -> Prefix {
        let len = len.min(32);
        Prefix {
            addr: Ipv4Addr::from(u32::from(addr) & mask(len)),
            len,
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.len) == u32::from(self.addr)
    }

    /// Går nätet att annonsera eller lära sig?
    pub fn usable(&self) -> bool {
        self.len == 0 && self.addr.is_unspecified()
            || (self.len > 0
                && !self.addr.is_unspecified()
                && !self.addr.is_multicast()
                && !self.addr.is_broadcast()
                && !self.addr.is_loopback()
                && self.addr.octets()[0] < 224)
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// Fördröjningen som betyder att nätet inte går att nå.
pub const UNREACHABLE: u32 = u32::MAX;

/// Ruttens mätvärden som de står i paketet (klassiskt format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metric {
    /// Summan av fördröjningarna i tiotals mikrosekunder gånger 256.
    pub delay: u32,
    /// 256 * 10^7 / minsta bandbredden i kbit/s.
    pub bandwidth: u32,
    pub mtu: u32,
    pub hops: u8,
    pub reliability: u8,
    pub load: u8,
    pub tag: u8,
    pub flags: u8,
}

impl Metric {
    pub const INFINITY: Metric = Metric {
        delay: UNREACHABLE,
        bandwidth: UNREACHABLE,
        mtu: 0,
        hops: 0,
        reliability: 255,
        load: 1,
        tag: 0,
        flags: 0,
    };

    pub fn reachable(&self) -> bool {
        self.delay != UNREACHABLE
    }
}

/// Uppgifterna om en rutt som kommer utifrån (extern).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct External {
    pub router_id: Ipv4Addr,
    pub asn: u32,
    pub tag: u32,
    pub metric: u32,
    /// RFC 7868 avsnitt 6.2: 3 = statisk, 11 = ansluten.
    pub protocol: u8,
    pub flags: u8,
}

pub const EXT_STATIC: u8 = 3;
pub const EXT_CONNECTED: u8 = 11;

/// En rutt i ett paket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// 0.0.0.0 = avsändarens adress.
    pub next_hop: Ipv4Addr,
    pub prefix: Prefix,
    pub metric: Metric,
    pub external: Option<External>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tlv {
    /// K1-K6 och hålltiden.
    Parameters {
        k: [u8; 6],
        hold: u16,
    },
    /// Grannar som inte ska ta emot nästa paket med CR-flaggan.
    Sequence(Vec<Ipv4Addr>),
    Version,
    /// Grannskapet med de här adresserna har avslutats.
    Termination(Vec<Ipv4Addr>),
    Route(Route),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub opcode: u8,
    pub flags: u32,
    pub seq: u32,
    pub ack: u32,
    pub asn: u16,
    pub tlvs: Vec<Tlv>,
}

impl Packet {
    pub fn new(opcode: u8, asn: u16) -> Packet {
        Packet {
            opcode,
            flags: 0,
            seq: 0,
            ack: 0,
            asn,
            tlvs: Vec::new(),
        }
    }

    pub fn routes(&self) -> impl Iterator<Item = &Route> {
        self.tlvs.iter().filter_map(|t| match t {
            Tlv::Route(r) => Some(r),
            _ => None,
        })
    }
}

/// Internetkontrollsumman.
pub fn checksum(b: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in b.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tlv(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend((body.len() as u16 + 4).to_be_bytes());
    out.extend(body);
}

/// Antalet adressbyte för ett nät. Standardrutten har en nollbyte, som Cisco.
fn address_bytes(len: u8) -> usize {
    usize::from(len.saturating_sub(1) / 8) + 1
}

fn encode_route(out: &mut Vec<u8>, r: &Route) {
    let mut b = r.next_hop.octets().to_vec();
    if let Some(e) = &r.external {
        b.extend(e.router_id.octets());
        b.extend(e.asn.to_be_bytes());
        b.extend(e.tag.to_be_bytes());
        b.extend(e.metric.to_be_bytes());
        b.extend([0, 0, e.protocol, e.flags]);
    }
    let m = &r.metric;
    b.extend(m.delay.to_be_bytes());
    b.extend(m.bandwidth.to_be_bytes());
    b.extend(&m.mtu.to_be_bytes()[1..]);
    b.extend([m.hops, m.reliability, m.load, m.tag, m.flags]);
    b.push(r.prefix.len);
    b.extend(&r.prefix.addr.octets()[..address_bytes(r.prefix.len)]);
    let kind = if r.external.is_some() { 0x0103 } else { 0x0102 };
    tlv(out, kind, &b);
}

/// Paketet som byte, med kontrollsumman ifylld.
pub fn encode(p: &Packet) -> Vec<u8> {
    let mut b = vec![2, p.opcode, 0, 0];
    b.extend(p.flags.to_be_bytes());
    b.extend(p.seq.to_be_bytes());
    b.extend(p.ack.to_be_bytes());
    b.extend([0, 0]);
    b.extend(p.asn.to_be_bytes());
    for t in &p.tlvs {
        match t {
            Tlv::Parameters { k, hold } => {
                let mut v = k.to_vec();
                v.extend(hold.to_be_bytes());
                tlv(&mut b, 1, &v);
            }
            // Vendor 12.4, EIGRP 1.2: grannen använder då klassiska TLV:er.
            Tlv::Version => tlv(&mut b, 4, &[12, 4, 1, 2]),
            Tlv::Sequence(list) => {
                let v: Vec<u8> = list
                    .iter()
                    .flat_map(|a| std::iter::once(4).chain(a.octets()))
                    .collect();
                tlv(&mut b, 3, &v);
            }
            Tlv::Termination(list) => {
                let v: Vec<u8> = list
                    .iter()
                    .flat_map(|a| std::iter::once(4).chain(a.octets()))
                    .collect();
                tlv(&mut b, 7, &v);
            }
            Tlv::Route(r) => encode_route(&mut b, r),
        }
    }
    let sum = checksum(&b);
    b[2..4].copy_from_slice(&sum.to_be_bytes());
    b
}

/// En läsare som aldrig går utanför.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn ip(&mut self) -> Option<Ipv4Addr> {
        Some(Ipv4Addr::from(self.u32()?))
    }
}

/// En rutt-TLV kan ha flera nät med samma mätvärden.
fn decode_routes(mut r: Reader, external: bool, out: &mut Vec<Tlv>, count: &mut usize) -> Option<()> {
    let next_hop = r.ip()?;
    let external = if external {
        let router_id = r.ip()?;
        let asn = r.u32()?;
        let tag = r.u32()?;
        let metric = r.u32()?;
        r.take(2)?;
        Some(External {
            router_id,
            asn,
            tag,
            metric,
            protocol: r.u8()?,
            flags: r.u8()?,
        })
    } else {
        None
    };
    let delay = r.u32()?;
    let bandwidth = r.u32()?;
    let mtu = r.take(3)?;
    let metric = Metric {
        delay,
        bandwidth,
        mtu: u32::from_be_bytes([0, mtu[0], mtu[1], mtu[2]]),
        hops: r.u8()?,
        reliability: r.u8()?,
        load: r.u8()?,
        tag: r.u8()?,
        flags: r.u8()?,
    };
    loop {
        let len = r.u8()?;
        if len > 32 {
            return None;
        }
        // RFC 7868 säger att standardrutten saknar adress; Cisco skickar en byte.
        let n = if len == 0 && r.0.is_empty() {
            0
        } else {
            address_bytes(len)
        };
        let mut addr = [0u8; 4];
        addr[..n].copy_from_slice(r.take(n)?);
        *count += 1;
        if *count > MAX_ROUTES {
            return None;
        }
        out.push(Tlv::Route(Route {
            next_hop,
            prefix: Prefix::new(Ipv4Addr::from(addr), len),
            metric,
            external,
        }));
        if r.0.is_empty() {
            return Some(());
        }
    }
}

fn address_list(mut r: Reader) -> Option<Vec<Ipv4Addr>> {
    let mut out = Vec::new();
    while !r.0.is_empty() {
        // Med eller utan längdbyte före varje adress.
        if r.0.len() % 4 != 0 && r.u8()? != 4 {
            return None;
        }
        out.push(r.ip()?);
        if out.len() > 64 {
            return None;
        }
    }
    Some(out)
}

/// Tolkar ett EIGRP-paket (utan IP-huvud). Allt som inte stämmer ger `None`.
pub fn decode(b: &[u8]) -> Option<Packet> {
    if b.len() < 20 || b.len() > MAX_PACKET || checksum(b) != 0 {
        return None;
    }
    let mut r = Reader(b);
    if r.u8()? != 2 {
        return None;
    }
    let opcode = r.u8()?;
    r.u16()?;
    let flags = r.u32()?;
    let seq = r.u32()?;
    let ack = r.u32()?;
    // Bara den vanliga adressfamiljen (VRID 0).
    if r.u16()? != 0 {
        return None;
    }
    let asn = r.u16()?;
    let mut tlvs = Vec::new();
    let mut routes = 0;
    let mut seen = 0;
    while !r.0.is_empty() {
        seen += 1;
        if seen > MAX_TLVS {
            return None;
        }
        let kind = r.u16()?;
        let len = usize::from(r.u16()?);
        let mut body = Reader(r.take(len.checked_sub(4)?)?);
        match kind {
            1 => {
                let k: [u8; 6] = body.take(6)?.try_into().ok()?;
                tlvs.push(Tlv::Parameters { k, hold: body.u16()? });
            }
            3 => tlvs.push(Tlv::Sequence(address_list(body)?)),
            4 => tlvs.push(Tlv::Version),
            7 => tlvs.push(Tlv::Termination(address_list(body)?)),
            0x0102 => decode_routes(body, false, &mut tlvs, &mut routes)?,
            0x0103 => decode_routes(body, true, &mut tlvs, &mut routes)?,
            // Okända TLV:er hoppas över.
            _ => {}
        }
    }
    Some(Packet {
        opcode,
        flags,
        seq,
        ack,
        asn,
        tlvs,
    })
}
