//! NetFlow v9, IPFIX och sFlow v5: det insamlaren tolkar och det exportören
//! skickar.
//!
//! Allt som tolkas här kommer från nätet och är opålitligt. Varje läsning är
//! kontrollerad ([`Reader`]), antalet mallar, fält och poster har tak, och ett
//! trasigt paket ger ett fel, aldrig en krasch.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Största datagram som tolkas.
pub const DATAGRAM_MAX: usize = 9216;
/// Mallar per exportör och totalt.
const TEMPLATES_PER_SOURCE: usize = 64;
const TEMPLATES_MAX: usize = 512;
/// Fält per mall och största post.
const FIELDS_MAX: usize = 64;
const RECORD_MAX: usize = 2048;
/// Poster som tas ur ett datagram.
const RECORDS_MAX: usize = 1000;

/// Ett flöde ur en post, riktningen är den paketen gick.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    pub dscp: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub tuple: Tuple,
    pub bytes: u64,
    pub packets: u64,
    /// Hur länge sedan flödets första och sista paket syntes (ms).
    pub first_ago_ms: u64,
    pub last_ago_ms: u64,
}

/// Vad ett datagram innehöll.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Observationsdomänen (NetFlow/IPFIX) eller underagenten (sFlow).
    pub domain: u32,
    pub records: Vec<Record>,
    /// Poster vars mall inte har kommit än.
    pub unknown: u32,
}

/// Kontrollerad läsning.
pub struct Reader<'a> {
    b: &'a [u8],
}

type R<T> = Result<T, &'static str>;

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }
    pub fn len(&self) -> usize {
        self.b.len()
    }
    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
    pub fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if n > self.b.len() {
            return Err("paketet är avklippt");
        }
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        Ok(head)
    }
    pub fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> R<u16> {
        let a = self.take(2)?;
        Ok(u16::from_be_bytes([a[0], a[1]]))
    }
    pub fn u32(&mut self) -> R<u32> {
        let a = self.take(4)?;
        Ok(u32::from_be_bytes([a[0], a[1], a[2], a[3]]))
    }
}

/// Ett tal på 1-8 byte.
fn number(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0, |n, &x| (n << 8) | u64::from(x))
}

fn v4(b: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(b).ok().map(|a| IpAddr::V4(Ipv4Addr::from(a)))
}

fn v6(b: &[u8]) -> Option<IpAddr> {
    <[u8; 16]>::try_from(b)
        .ok()
        .map(|a| IpAddr::V6(Ipv6Addr::from(a)))
}

#[derive(Clone, Debug)]
struct Template {
    /// (fältets nummer, längd; 0xffff = variabel; 0 = företagsfält som hoppas över)
    fields: Vec<(u16, u16)>,
}

/// Mallarna per (avsändare, domän, nummer).
#[derive(Default)]
pub struct Templates {
    map: HashMap<(IpAddr, u32, u16), Template>,
}

impl Templates {
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    fn insert(&mut self, key: (IpAddr, u32, u16), t: Template) -> R<()> {
        if !self.map.contains_key(&key) {
            let mine = self.map.keys().filter(|k| k.0 == key.0).count();
            if mine >= TEMPLATES_PER_SOURCE || self.map.len() >= TEMPLATES_MAX {
                return Err("för många mallar");
            }
        }
        self.map.insert(key, t);
        Ok(())
    }
}

/// Tolkar ett NetFlow v9- eller IPFIX-datagram från `source`.
pub fn netflow(data: &[u8], source: IpAddr, templates: &mut Templates) -> R<Parsed> {
    if data.len() > DATAGRAM_MAX {
        return Err("för stort datagram");
    }
    let mut r = Reader::new(data);
    let version = r.u16()?;
    let mut out = Parsed::default();
    // v9: antal poster, drifttid (ms), klockan. IPFIX: längd, klockan.
    let (uptime, export_secs) = match version {
        9 => {
            r.u16()?;
            let uptime = r.u32()?;
            let secs = r.u32()?;
            r.u32()?;
            out.domain = r.u32()?;
            (uptime, secs)
        }
        10 => {
            let len = usize::from(r.u16()?);
            if len < 16 || len > data.len() {
                return Err("fel längd i IPFIX-huvudet");
            }
            let secs = r.u32()?;
            r.u32()?;
            out.domain = r.u32()?;
            r = Reader::new(&data[16..len]);
            (0, secs)
        }
        _ => return Err("okänd NetFlow-version"),
    };
    while r.len() >= 4 {
        let id = r.u16()?;
        let len = usize::from(r.u16()?);
        if len < 4 {
            return Err("fel längd på en mängd");
        }
        let mut set = Reader::new(r.take(len - 4)?);
        let template_set = (version == 9 && id == 0) || (version == 10 && id == 2);
        if template_set {
            while set.len() >= 4 {
                let tid = set.u16()?;
                let count = usize::from(set.u16()?);
                if tid < 256 || count > FIELDS_MAX {
                    return Err("ogiltig mall");
                }
                let mut fields = Vec::with_capacity(count);
                let mut fixed = 0usize;
                for _ in 0..count {
                    let mut field = set.u16()?;
                    let flen = set.u16()?;
                    if version == 10 && field & 0x8000 != 0 {
                        set.u32()?;
                        field = 0;
                    }
                    if flen != 0xffff {
                        fixed += usize::from(flen);
                    } else if version == 9 {
                        return Err("ogiltig fältlängd");
                    }
                    fields.push((field, flen));
                }
                // Utan fasta eller variabla byte skulle posterna aldrig ta slut.
                if fixed > RECORD_MAX || (fixed == 0 && fields.iter().all(|f| f.1 != 0xffff)) {
                    return Err("ogiltig mall");
                }
                templates.insert((source, out.domain, tid), Template { fields })?;
            }
        } else if id >= 256 {
            let Some(t) = templates.map.get(&(source, out.domain, id)) else {
                out.unknown += 1;
                continue;
            };
            data_set(&mut set, t, uptime, export_secs, &mut out)?;
        }
        // Alternativmallar och annat hoppas över.
    }
    Ok(out)
}

fn data_set(set: &mut Reader, t: &Template, uptime: u32, export_secs: u32, out: &mut Parsed) -> R<()> {
    let min: usize = t
        .fields
        .iter()
        .map(|f| if f.1 == 0xffff { 1 } else { usize::from(f.1) })
        .sum();
    // Det som är kortare än en post är utfyllnad.
    while min > 0 && set.len() >= min {
        if out.records.len() >= RECORDS_MAX {
            return Err("för många poster");
        }
        let (mut src, mut dst) = (None, None);
        let (mut proto, mut tos, mut sport, mut dport, mut icmp) = (0u8, 0u8, 0u16, 0u16, 0u16);
        let (mut bytes, mut packets) = (0u64, 0u64);
        let (mut first, mut last, mut first_ms, mut last_ms) = (None, None, None, None);
        for &(field, flen) in &t.fields {
            let len = if flen == 0xffff {
                match set.u8()? {
                    255 => usize::from(set.u16()?),
                    n => usize::from(n),
                }
            } else {
                usize::from(flen)
            };
            let v = set.take(len)?;
            match field {
                1 => bytes = number(v),
                2 => packets = number(v),
                4 => proto = number(v) as u8,
                5 => tos = number(v) as u8,
                7 => sport = number(v) as u16,
                8 => src = v4(v),
                11 => dport = number(v) as u16,
                12 => dst = v4(v),
                21 => last = Some(number(v) as u32),
                22 => first = Some(number(v) as u32),
                27 => src = v6(v),
                28 => dst = v6(v),
                32 | 139 => icmp = number(v) as u16,
                152 => first_ms = Some(number(v)),
                153 => last_ms = Some(number(v)),
                _ => {}
            }
        }
        let (Some(src), Some(dst)) = (src, dst) else {
            continue;
        };
        if proto == 1 || proto == 58 {
            (sport, dport) = (0, if icmp != 0 { icmp } else { dport });
        }
        let export_ms = u64::from(export_secs) * 1000;
        let ago = |switched: Option<u32>, abs: Option<u64>| match (switched, abs) {
            (_, Some(ms)) => export_ms.saturating_sub(ms),
            // Drifttiden slår runt efter 49 dagar.
            (Some(s), None) => u64::from(uptime.wrapping_sub(s)),
            _ => 0,
        };
        // Äldre än en timme är fel i tiden, inte ett så gammalt flöde.
        let cap = |ms: u64| if ms > 3_600_000 { 0 } else { ms };
        let last_ago = cap(ago(last, last_ms));
        out.records.push(Record {
            tuple: Tuple {
                src,
                dst,
                proto,
                sport,
                dport,
                dscp: tos >> 2,
            },
            bytes,
            packets,
            first_ago_ms: cap(ago(first, first_ms)).max(last_ago),
            last_ago_ms: last_ago,
        });
    }
    Ok(())
}

/// IP-paketets huvud: flödet och paketets längd. `b` börjar vid IP-huvudet och
/// får vara avklippt.
pub fn ip_packet(b: &[u8]) -> Option<(Tuple, u64)> {
    let version = b.first()? >> 4;
    let (src, dst, proto, tos, total, offset, fragment) = match version {
        4 => {
            let ihl = usize::from(b[0] & 0x0f) * 4;
            if ihl < 20 || b.len() < 20 {
                return None;
            }
            let total = u64::from(u16::from_be_bytes([b[2], b[3]]));
            let fragment = u16::from_be_bytes([b[6], b[7]]) & 0x1fff != 0;
            (v4(&b[12..16])?, v4(&b[16..20])?, b[9], b[1], total, ihl, fragment)
        }
        6 => {
            if b.len() < 40 {
                return None;
            }
            let tos = (b[0] << 4) | (b[1] >> 4);
            let total = 40 + u64::from(u16::from_be_bytes([b[4], b[5]]));
            (v6(&b[8..24])?, v6(&b[24..40])?, b[6], tos, total, 40, false)
        }
        _ => return None,
    };
    let (mut sport, mut dport) = (0, 0);
    if !fragment && let Some(l4) = b.get(offset..offset + 4) {
        match proto {
            6 | 17 | 132 => {
                sport = u16::from_be_bytes([l4[0], l4[1]]);
                dport = u16::from_be_bytes([l4[2], l4[3]]);
            }
            // Typ och kod, som NetFlow skriver dem.
            1 | 58 => dport = u16::from_be_bytes([l4[0], l4[1]]),
            _ => {}
        }
    }
    Some((
        Tuple {
            src,
            dst,
            proto,
            sport,
            dport,
            dscp: tos >> 2,
        },
        total,
    ))
}

/// En Ethernetram (avklippt): IP-paketet i den.
fn ethernet(b: &[u8]) -> Option<(Tuple, u64)> {
    let mut at = 12;
    for _ in 0..3 {
        let kind = u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]);
        match kind {
            0x8100 | 0x88a8 => at += 4,
            0x0800 | 0x86dd => return ip_packet(b.get(at + 2..)?),
            _ => return None,
        }
    }
    None
}

/// Tolkar ett sFlow v5-datagram. Bara flödesprover med paketets huvud räknas;
/// räknarprover hoppas över.
pub fn sflow(data: &[u8]) -> R<Parsed> {
    if data.len() > DATAGRAM_MAX {
        return Err("för stort datagram");
    }
    let mut r = Reader::new(data);
    if r.u32()? != 5 {
        return Err("inte sFlow v5");
    }
    match r.u32()? {
        1 => r.take(4)?,
        2 => r.take(16)?,
        _ => return Err("okänd adresstyp"),
    };
    let mut out = Parsed {
        domain: r.u32()?,
        ..Parsed::default()
    };
    r.u32()?;
    r.u32()?;
    let samples = r.u32()?;
    if samples > 256 {
        return Err("för många prover");
    }
    for _ in 0..samples {
        let format = r.u32()?;
        let len = r.u32()? as usize;
        let mut s = Reader::new(r.take(len)?);
        let expanded = match format {
            1 => false,
            3 => true,
            _ => continue,
        };
        s.u32()?;
        s.u32()?;
        if expanded {
            s.u32()?;
        }
        let rate = u64::from(s.u32()?.max(1));
        s.take(if expanded { 24 } else { 16 })?;
        let records = s.u32()?;
        if records > 32 {
            return Err("för många delposter");
        }
        for _ in 0..records {
            let kind = s.u32()?;
            let len = s.u32()? as usize;
            let mut d = Reader::new(s.take(len)?);
            if kind != 1 {
                continue;
            }
            let protocol = d.u32()?;
            let frame = u64::from(d.u32()?);
            d.u32()?;
            let header_len = d.u32()? as usize;
            let header = d.take(header_len)?;
            let found = match protocol {
                1 => ethernet(header),
                11 | 12 => ip_packet(header),
                _ => None,
            };
            let Some((tuple, total)) = found else { continue };
            // Segmenterade stora paket kan sakna längd i huvudet.
            let bytes = if total == 0 {
                frame.saturating_sub(18)
            } else {
                total
            };
            out.records.push(Record {
                tuple,
                bytes: bytes.saturating_mul(rate),
                packets: rate,
                first_ago_ms: 0,
                last_ago_ms: 0,
            });
        }
    }
    Ok(out)
}

/// Ett flöde som exportören skickar. Tiderna är exportörens drifttid i ms.
#[derive(Clone, Copy, Debug)]
pub struct Export {
    pub tuple: Tuple,
    pub bytes: u64,
    pub packets: u64,
    pub first_ms: u64,
    pub last_ms: u64,
}

/// Poster per datagram, så att det ryms i en vanlig MTU.
pub const EXPORT_PER_DATAGRAM: usize = 14;

/// Bygger ett datagram med mallarna och `flows` (högst
/// [`EXPORT_PER_DATAGRAM`]). `uptime_ms` och `now_ms` (Unix) gäller nu.
pub fn encode(
    version: u16,
    domain: u32,
    sequence: u32,
    uptime_ms: u64,
    now_ms: u64,
    flows: &[Export],
) -> Vec<u8> {
    let ipfix = version == 10;
    // Mall 256 för IPv4 och 257 för IPv6.
    let fields = |v6: bool| -> Vec<(u16, u16)> {
        let (src, dst, len) = if v6 { (27, 28, 16) } else { (8, 12, 4) };
        let time = if ipfix {
            [(152, 8), (153, 8)]
        } else {
            [(22, 4), (21, 4)]
        };
        let mut v = vec![
            (src, len),
            (dst, len),
            (7, 2),
            (11, 2),
            (4, 1),
            (5, 1),
            (1, 8),
            (2, 8),
        ];
        v.extend(time);
        v
    };
    let mut body = Vec::new();
    let mut templates = Vec::new();
    for (id, v6) in [(256u16, false), (257, true)] {
        let f = fields(v6);
        templates.extend(id.to_be_bytes());
        templates.extend((f.len() as u16).to_be_bytes());
        for (a, b) in f {
            templates.extend(a.to_be_bytes());
            templates.extend(b.to_be_bytes());
        }
    }
    push_set(&mut body, if ipfix { 2 } else { 0 }, &templates);
    let mut count = 2;
    for (id, want_v6) in [(256u16, false), (257, true)] {
        let mut data = Vec::new();
        for f in flows.iter().filter(|f| f.tuple.src.is_ipv6() == want_v6) {
            for a in [f.tuple.src, f.tuple.dst] {
                match a {
                    IpAddr::V4(a) => data.extend(a.octets()),
                    IpAddr::V6(a) => data.extend(a.octets()),
                }
            }
            data.extend(f.tuple.sport.to_be_bytes());
            data.extend(f.tuple.dport.to_be_bytes());
            data.extend([f.tuple.proto, f.tuple.dscp << 2]);
            data.extend(f.bytes.to_be_bytes());
            data.extend(f.packets.to_be_bytes());
            for t in [f.first_ms, f.last_ms] {
                if ipfix {
                    let abs = now_ms.saturating_sub(uptime_ms.saturating_sub(t));
                    data.extend(abs.to_be_bytes());
                } else {
                    data.extend((t as u32).to_be_bytes());
                }
            }
            count += 1;
        }
        if !data.is_empty() {
            push_set(&mut body, id, &data);
        }
    }
    let mut out = Vec::new();
    out.extend(version.to_be_bytes());
    let secs = (now_ms / 1000) as u32;
    if ipfix {
        out.extend(((body.len() + 16) as u16).to_be_bytes());
        out.extend(secs.to_be_bytes());
    } else {
        out.extend((count as u16).to_be_bytes());
        out.extend((uptime_ms as u32).to_be_bytes());
        out.extend(secs.to_be_bytes());
    }
    out.extend(sequence.to_be_bytes());
    out.extend(domain.to_be_bytes());
    out.extend(body);
    out
}

/// En mängd, utfylld till jämna fyra byte.
fn push_set(out: &mut Vec<u8>, id: u16, data: &[u8]) {
    let pad = (4 - data.len() % 4) % 4;
    out.extend(id.to_be_bytes());
    out.extend(((data.len() + pad + 4) as u16).to_be_bytes());
    out.extend_from_slice(data);
    out.resize(out.len() + pad, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> IpAddr {
        "10.0.0.1".parse().unwrap()
    }

    fn export(src: &str, dst: &str) -> Export {
        Export {
            tuple: Tuple {
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                proto: 6,
                sport: 40000,
                dport: 80,
                dscp: 46,
            },
            bytes: 5_000_000_000,
            packets: 7,
            first_ms: 1_000,
            last_ms: 9_000,
        }
    }

    #[test]
    fn det_exportoren_skickar_tolkas_igen() {
        let flows = [export("10.1.0.2", "10.2.0.2"), export("fd00::1", "fd00::2")];
        for version in [9, 10] {
            let data = encode(version, 7, 1, 10_000, 1_700_000_000_000, &flows);
            let p = netflow(&data, source(), &mut Templates::default()).unwrap();
            assert_eq!(p.domain, 7);
            assert_eq!(p.records.len(), 2, "version {version}");
            for (r, f) in p.records.iter().zip(&flows) {
                assert_eq!(r.tuple, f.tuple);
                assert_eq!((r.bytes, r.packets), (f.bytes, f.packets));
                assert_eq!(r.last_ago_ms, 1_000, "version {version}");
                assert_eq!(r.first_ago_ms, 9_000, "version {version}");
            }
        }
    }

    #[test]
    fn data_fore_mallen_raknas_som_okand() {
        let data = encode(
            9,
            1,
            1,
            10_000,
            1_700_000_000_000,
            &[export("10.1.0.2", "10.2.0.2")],
        );
        // Bara datamängden: hoppa över huvudet (20) och mallmängden.
        let skip = 20 + usize::from(u16::from_be_bytes([data[22], data[23]]));
        let only = [&data[..20], &data[skip..]].concat();
        let p = netflow(&only, source(), &mut Templates::default()).unwrap();
        assert_eq!((p.records.len(), p.unknown), (0, 1));
    }

    #[test]
    fn trasiga_paket_ger_fel_utan_krasch() {
        let good = encode(
            9,
            1,
            1,
            10_000,
            1_700_000_000_000,
            &[export("10.1.0.2", "10.2.0.2")],
        );
        let ipfix = encode(
            10,
            1,
            1,
            10_000,
            1_700_000_000_000,
            &[export("10.1.0.2", "10.2.0.2")],
        );
        let mut templates = Templates::default();
        for data in [&good, &ipfix] {
            for n in 0..data.len() {
                let _ = netflow(&data[..n], source(), &mut templates);
                let _ = sflow(&data[..n]);
                let _ = ip_packet(&data[..n]);
                let _ = ethernet(&data[..n]);
            }
            // Varje byte för sig förvanskad.
            for i in 0..data.len() {
                let mut bad = data.clone();
                bad[i] = 0xff;
                let _ = netflow(&bad, source(), &mut templates);
                bad[i] = 0;
                let _ = netflow(&bad, source(), &mut templates);
            }
        }
        // Slumpade byte (fast frö).
        let mut x = 0x1234_5678_u32;
        for _ in 0..3000 {
            let mut d = Vec::new();
            for _ in 0..(x % 200) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                d.push(x as u8);
            }
            x = x.wrapping_add(1) | 1;
            let _ = netflow(&d, source(), &mut templates);
            for (head, len) in [(9u16, 0usize), (10, d.len() + 2)] {
                let mut v = head.to_be_bytes().to_vec();
                if head == 10 {
                    v.extend((len as u16).to_be_bytes());
                }
                v.extend(&d);
                let _ = netflow(&v, source(), &mut templates);
            }
            let mut v = 5u32.to_be_bytes().to_vec();
            v.extend(1u32.to_be_bytes());
            v.extend(&d);
            let _ = sflow(&v);
        }
    }

    #[test]
    fn mallar_har_tak() {
        let mut t = Templates::default();
        for tid in 256..1000u16 {
            let mut d = vec![0, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            d.extend([0, 0, 0, 12]);
            d.extend(tid.to_be_bytes());
            d.extend([0, 1, 0, 8, 0, 4]);
            let _ = netflow(&d, source(), &mut t);
        }
        assert_eq!(t.len(), TEMPLATES_PER_SOURCE);
        // En mall utan längd skulle ge oändligt många poster.
        let mut d = vec![0, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        d.extend([0, 0, 0, 12, 1, 0, 0, 1, 0, 8, 0, 0]);
        assert!(netflow(&d, "10.9.9.9".parse().unwrap(), &mut t).is_err());
    }

    fn be(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_be_bytes()).collect()
    }

    #[test]
    fn sflow_med_provtakt() {
        // Ethernet + IPv4 (längd 1428) + UDP.
        let mut frame = vec![0u8; 12];
        frame.extend([0x81, 0, 0, 10, 0x08, 0x00]);
        frame.extend([
            0x45, 0xb8, 0x05, 0x94, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x10, 0, 0, 53,
        ]);
        let pad = (4 - frame.len() % 4) % 4;
        let mut record = be(&[1, 1450, 4, frame.len() as u32]);
        record.extend(&frame);
        record.resize(record.len() + pad, 0);
        let mut sample = be(&[1, 2, 4, 0, 0, 1, 2, 1, 1, record.len() as u32]);
        sample.extend(&record);
        let mut d = be(&[5, 1, 0x7f01_0003, 3, 1, 100, 1, 1, sample.len() as u32]);
        d.extend(sample);
        let p = sflow(&d).unwrap();
        assert_eq!(p.domain, 3);
        let r = p.records[0];
        assert_eq!((r.bytes, r.packets), (1428 * 4, 4));
        assert_eq!((r.tuple.sport, r.tuple.dport, r.tuple.dscp), (4096, 53, 46));
        for n in 0..d.len() {
            let _ = sflow(&d[..n]);
        }
    }
}
