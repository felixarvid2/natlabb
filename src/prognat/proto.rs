//! Protobuf-kodningen för de få gNMI-meddelanden som behövs, för hand: det
//! slipper `protoc` och genererad kod. Okända fält hoppas över. Indata är
//! opålitligt: alla längder prövas, och antalet fält har ett tak.

use super::{Error, Tag};

/// Flest fält i ett meddelande, på alla nivåer tillsammans.
pub const FIELDS_MAX: usize = 4000;

#[derive(Debug, PartialEq)]
pub enum Wire<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    /// Fasta 4 eller 8 byte; används inte.
    Fixed,
}

fn bad() -> Error {
    Error::new(Tag::MalformedMessage, "Ogiltig protobuf.")
}

fn varint(b: &[u8], at: &mut usize) -> Result<u64, Error> {
    let mut out = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *b.get(*at).ok_or_else(bad)?;
        *at += 1;
        if shift == 63 && byte > 1 {
            return Err(bad());
        }
        out |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(out);
        }
    }
    Err(bad())
}

/// Fälten i ett meddelande: nummer och värde.
pub fn fields<'a>(b: &'a [u8], left: &mut usize) -> Result<Vec<(u64, Wire<'a>)>, Error> {
    let mut at = 0;
    let mut out = Vec::new();
    while at < b.len() {
        *left = left
            .checked_sub(1)
            .ok_or_else(|| Error::new(Tag::TooBig, "För många fält."))?;
        let key = varint(b, &mut at)?;
        let number = key >> 3;
        if number == 0 {
            return Err(bad());
        }
        let value = match key & 7 {
            0 => Wire::Varint(varint(b, &mut at)?),
            1 | 5 => {
                at += if key & 7 == 1 { 8 } else { 4 };
                if at > b.len() {
                    return Err(bad());
                }
                Wire::Fixed
            }
            2 => {
                let len = usize::try_from(varint(b, &mut at)?).map_err(|_| bad())?;
                let end = at.checked_add(len).filter(|e| *e <= b.len()).ok_or_else(bad)?;
                let v = &b[at..end];
                at = end;
                Wire::Bytes(v)
            }
            _ => return Err(bad()),
        };
        out.push((number, value));
    }
    Ok(out)
}

pub fn bytes<'a>(w: &Wire<'a>) -> Result<&'a [u8], Error> {
    match w {
        Wire::Bytes(b) => Ok(b),
        _ => Err(bad()),
    }
}

pub fn number(w: &Wire<'_>) -> Result<u64, Error> {
    match w {
        Wire::Varint(v) => Ok(*v),
        _ => Err(bad()),
    }
}

pub fn text<'a>(w: &Wire<'a>) -> Result<&'a str, Error> {
    std::str::from_utf8(bytes(w)?).map_err(|_| bad())
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Ett meddelande som byggs.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn number(&mut self, field: u64, v: u64) -> &mut Writer {
        put_varint(&mut self.0, field << 3);
        put_varint(&mut self.0, v);
        self
    }

    pub fn bytes(&mut self, field: u64, v: &[u8]) -> &mut Writer {
        put_varint(&mut self.0, (field << 3) | 2);
        put_varint(&mut self.0, v.len() as u64);
        self.0.extend_from_slice(v);
        self
    }
}
