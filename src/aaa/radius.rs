//! RADIUS-inloggning för administratörer (RFC 2865, PAP). Svaret måste ha
//! rätt Response Authenticator och Message-Authenticator (RFC 3579), annars
//! räknas det inte.

use crate::mstp::md5;

pub const ACCESS_REQUEST: u8 = 1;
pub const ACCESS_ACCEPT: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;
pub const ACCESS_CHALLENGE: u8 = 11;
const USER_NAME: u8 = 1;
const USER_PASSWORD: u8 = 2;
const SERVICE_TYPE: u8 = 6;
const VENDOR: u8 = 26;
const CALLING_STATION: u8 = 31;
const NAS_IDENTIFIER: u8 = 32;
const MESSAGE_AUTHENTICATOR: u8 = 80;
const CISCO: u32 = 9;
const CISCO_AVPAIR: u8 = 1;
pub const PACKET_MAX: usize = 4096;

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    inner.extend(data);
    let mut outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend(md5(&inner));
    md5(&outer)
}

/// `User-Password` (RFC 2865, 5.2).
fn hide(password: &str, secret: &str, authenticator: &[u8; 16]) -> Vec<u8> {
    let mut data = password.as_bytes()[..password.len().min(128)].to_vec();
    data.resize(data.len().max(1).div_ceil(16) * 16, 0);
    let mut last = authenticator.to_vec();
    for chunk in data.chunks_mut(16) {
        let mut seed = secret.as_bytes().to_vec();
        seed.extend(&last);
        for (b, p) in chunk.iter_mut().zip(md5(&seed)) {
            *b ^= p;
        }
        last = chunk.to_vec();
    }
    data
}

fn attribute(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    let value = &value[..value.len().min(253)];
    out.push(kind);
    out.push(value.len() as u8 + 2);
    out.extend(value);
}

/// Access-Request. `authenticator` är 16 slumpade byte.
pub fn request(
    id: u8,
    authenticator: &[u8; 16],
    secret: &str,
    user: &str,
    password: &str,
    device: &str,
    remote: &str,
) -> Vec<u8> {
    let mut a = Vec::new();
    // Först, så att det går att lita på ordningen (BlastRADIUS).
    attribute(&mut a, MESSAGE_AUTHENTICATOR, &[0; 16]);
    attribute(&mut a, USER_NAME, user.as_bytes());
    attribute(&mut a, USER_PASSWORD, &hide(password, secret, authenticator));
    attribute(&mut a, NAS_IDENTIFIER, device.as_bytes());
    attribute(&mut a, CALLING_STATION, remote.as_bytes());
    attribute(&mut a, SERVICE_TYPE, &7u32.to_be_bytes());
    let mut p = vec![ACCESS_REQUEST, id];
    p.extend(((20 + a.len()) as u16).to_be_bytes());
    p.extend(authenticator);
    p.extend(&a);
    let mac = hmac_md5(secret.as_bytes(), &p);
    p[22..38].copy_from_slice(&mac);
    p
}

/// Attributen i ett paket.
fn attributes(mut b: &[u8]) -> Option<Vec<(u8, usize, &[u8])>> {
    let (mut out, mut at) = (Vec::new(), 20);
    while !b.is_empty() {
        let len = usize::from(*b.get(1)?);
        if len < 2 || len > b.len() {
            return None;
        }
        out.push((b[0], at + 2, &b[2..len]));
        at += len;
        b = &b[len..];
    }
    Some(out)
}

#[derive(Debug, PartialEq)]
pub struct Reply {
    pub code: u8,
    /// `shell:priv-lvl` ur Cisco-AVPair, annars ur Service-Type.
    pub privilege: Option<u8>,
}

/// Svaret på en fråga med `id` och `authenticator`, om det är äkta.
pub fn reply(packet: &[u8], id: u8, authenticator: &[u8; 16], secret: &str) -> Option<Reply> {
    if packet.len() < 20 || packet.len() > PACKET_MAX || packet[1] != id {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if len < 20 || len > packet.len() {
        return None;
    }
    let packet = &packet[..len];
    let mut check = packet.to_vec();
    check[4..20].copy_from_slice(authenticator);
    let mut signed = check.clone();
    signed.extend(secret.as_bytes());
    if md5(&signed) != packet[4..20] {
        return None;
    }
    let attrs = attributes(&packet[20..])?;
    let &(_, at, mac) = attrs.iter().find(|a| a.0 == MESSAGE_AUTHENTICATOR)?;
    if mac.len() != 16 {
        return None;
    }
    check[at..at + 16].fill(0);
    if hmac_md5(secret.as_bytes(), &check) != mac {
        return None;
    }
    let mut privilege = None;
    let mut service = None;
    for (kind, _, v) in attrs {
        if kind == SERVICE_TYPE && v.len() == 4 {
            service = match u32::from_be_bytes([v[0], v[1], v[2], v[3]]) {
                6 => Some(15),
                7 => Some(1),
                _ => None,
            };
        }
        if kind == VENDOR
            && v.len() > 6
            && v[..4] == CISCO.to_be_bytes()
            && v[4] == CISCO_AVPAIR
            && let Some(text) = std::str::from_utf8(&v[6..]).ok()
            && let Some(level) = text.strip_prefix("shell:priv-lvl=")
        {
            privilege = level.parse().ok().filter(|l| *l <= 15);
        }
    }
    Some(Reply {
        code: packet[0],
        privilege: privilege.or(service),
    })
}
