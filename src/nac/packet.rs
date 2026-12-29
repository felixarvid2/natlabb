//! De RADIUS-paket vakten läser och skriver (RFC 2865, 2868 och 3579). Allt
//! som kommer från nätet har gränser, och inget i ett svar används innan
//! signaturen stämmer.

use std::net::Ipv4Addr;

use crate::mstp::md5;

pub const ACCESS_REQUEST: u8 = 1;
pub const ACCESS_ACCEPT: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;
/// Ett RADIUS-paket är högst så här stort.
pub const MAX_LEN: usize = 4096;

const USER_NAME: u8 = 1;
const USER_PASSWORD: u8 = 2;
const NAS_IP_ADDRESS: u8 = 4;
const SERVICE_TYPE: u8 = 6;
pub const CALLING_STATION_ID: u8 = 31;
pub const NAS_IDENTIFIER: u8 = 32;
const TUNNEL_TYPE: u8 = 64;
const TUNNEL_MEDIUM_TYPE: u8 = 65;
const MESSAGE_AUTHENTICATOR: u8 = 80;
const TUNNEL_PRIVATE_GROUP_ID: u8 = 81;
const CALL_CHECK: u32 = 10;
const VLAN: u32 = 13;
const IEEE_802: u32 = 6;

/// HMAC-MD5 (RFC 2104).
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..16].copy_from_slice(&md5(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&md5(&inner));
    md5(&outer)
}

/// Ett paket vars längder stämmer.
#[derive(Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub code: u8,
    pub id: u8,
    pub authenticator: [u8; 16],
    /// Exakt så långt som längdfältet säger.
    pub raw: &'a [u8],
}

impl<'a> Packet<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<Packet<'a>> {
        let len = usize::from(u16::from_be_bytes([*buf.get(2)?, *buf.get(3)?]));
        if !(20..=MAX_LEN).contains(&len) || len > buf.len() {
            return None;
        }
        let raw = &buf[..len];
        let mut at = 20;
        while at < len {
            let n = usize::from(*raw.get(at + 1)?);
            if n < 2 || at + n > len {
                return None;
            }
            at += n;
        }
        Some(Packet {
            code: raw[0],
            id: raw[1],
            authenticator: raw[4..20].try_into().ok()?,
            raw,
        })
    }

    /// Attributen: (typ, värde, värdets plats i paketet).
    fn attrs(&self) -> impl Iterator<Item = (u8, &'a [u8], usize)> {
        let raw = self.raw;
        let mut at = 20;
        std::iter::from_fn(move || {
            if at + 2 > raw.len() {
                return None;
            }
            let (kind, n) = (raw[at], usize::from(raw[at + 1]));
            let value = raw.get(at + 2..at + n)?;
            let start = at + 2;
            at += n.max(2);
            Some((kind, value, start))
        })
    }

    pub fn attr(&self, kind: u8) -> Option<&'a [u8]> {
        self.attrs().find(|a| a.0 == kind).map(|a| a.1)
    }

    /// Är svaret signerat av den som kan hemligheten, för frågan med
    /// `request`-autentiseraren? Message-Authenticator måste finnas: utan den
    /// går ett svar att förfalska på vägen (Blast-RADIUS, CVE-2024-3596).
    pub fn verify_reply(&self, request: &[u8; 16], secret: &str) -> bool {
        let mut signed = self.raw.to_vec();
        signed[4..20].copy_from_slice(request);
        let mut data = signed.clone();
        data.extend_from_slice(secret.as_bytes());
        if md5(&data) != self.authenticator {
            return false;
        }
        let found: Vec<_> = self.attrs().filter(|a| a.0 == MESSAGE_AUTHENTICATOR).collect();
        match found[..] {
            [(_, value, at)] if value.len() == 16 => {
                signed[at..at + 16].fill(0);
                hmac_md5(secret.as_bytes(), &signed) == value
            }
            _ => false,
        }
    }

    /// VLAN:et i ett Access-Accept. `Ok(None)` = inget angivet. Ett fel när
    /// attributen finns men inte går att förstå.
    pub fn vlan(&self) -> Result<Option<u16>, &'static str> {
        let group = self.attr(TUNNEL_PRIVATE_GROUP_ID);
        let kind = self.attr(TUNNEL_TYPE);
        let medium = self.attr(TUNNEL_MEDIUM_TYPE);
        if group.is_none() && kind.is_none() && medium.is_none() {
            return Ok(None);
        }
        // Första byten är en tagg, resten värdet.
        let tagged = |v: Option<&[u8]>| match v {
            Some([_, a, b, c]) => Some(u32::from_be_bytes([0, *a, *b, *c])),
            _ => None,
        };
        if tagged(kind) != Some(VLAN) || tagged(medium) != Some(IEEE_802) {
            return Err("svarets tunnelattribut säger inte VLAN");
        }
        let group = match group {
            Some([tag, rest @ ..]) if *tag <= 0x1f => rest,
            Some(all) => all,
            None => return Err("svaret saknar Tunnel-Private-Group-Id"),
        };
        std::str::from_utf8(group)
            .ok()
            .filter(|s| (1..=4).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .filter(|v| (1..=4094).contains(v))
            .map(Some)
            .ok_or("svarets VLAN är inget nummer från 1 till 4094")
    }
}

/// `Calling-Station-Id` (`AA-BB-CC-DD-EE-FF`) som `aa:bb:cc:dd:ee:ff`.
pub fn station(v: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(v).ok()?.replace('-', ":");
    crate::model::mac_normalized(&s)
}

/// Frågan för MAC-inloggning: adressen som namn och lösenord (PAP),
/// `Service-Type = Call-Check`.
pub fn mab_request(id: u8, authenticator: &[u8; 16], mac: &str, secret: &str, nas: Ipv4Addr) -> Vec<u8> {
    let plain: String = mac.chars().filter(|c| *c != ':').collect();
    // PAP: lösenordet i block om 16 tecken, XOR med MD5 (RFC 2865 5.2).
    let mut password = plain.clone().into_bytes();
    password.resize(password.len().div_ceil(16).max(1) * 16, 0);
    let mut last = authenticator.to_vec();
    for block in password.chunks_mut(16) {
        let mut data = secret.as_bytes().to_vec();
        data.extend_from_slice(&last);
        for (b, h) in block.iter_mut().zip(md5(&data)) {
            *b ^= h;
        }
        last = block.to_vec();
    }
    let station = mac.replace(':', "-").to_ascii_uppercase();
    let mut p = vec![ACCESS_REQUEST, id, 0, 0];
    p.extend_from_slice(authenticator);
    let mut add = |kind: u8, value: &[u8]| {
        p.push(kind);
        p.push(u8::try_from(value.len() + 2).unwrap_or(2));
        p.extend_from_slice(value);
    };
    add(MESSAGE_AUTHENTICATOR, &[0; 16]);
    add(USER_NAME, plain.as_bytes());
    add(USER_PASSWORD, &password);
    add(SERVICE_TYPE, &CALL_CHECK.to_be_bytes());
    add(CALLING_STATION_ID, station.as_bytes());
    add(NAS_IP_ADDRESS, &nas.octets());
    let len = u16::try_from(p.len()).unwrap_or(0);
    p[2..4].copy_from_slice(&len.to_be_bytes());
    let signature = hmac_md5(secret.as_bytes(), &p);
    p[22..38].copy_from_slice(&signature);
    p
}
