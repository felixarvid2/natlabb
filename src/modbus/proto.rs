//! Modbus TCP: ramar, förfrågningar, svar och en klient. Bara funktionskoderna
//! 1, 2, 3, 4, 5, 6, 15 och 16. Modbus har ingen inloggning och ingen
//! kryptering: den som når porten kan läsa och skriva.
//!
//! Allt som läses ur nätet har en fast gräns, och skräp ger en felkod eller ett
//! fel, aldrig panik.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Okänd funktionskod.
pub const ILLEGAL_FUNCTION: u8 = 1;
/// Adressen finns inte.
pub const ILLEGAL_ADDRESS: u8 = 2;
/// Värdet eller antalet går inte.
pub const ILLEGAL_VALUE: u8 = 3;
/// Fel unit id (samma kod som en gateway ger för en enhet som inte svarar).
pub const NO_SUCH_UNIT: u8 = 0x0B;

/// Längsta PDU enligt standarden.
pub const PDU_MAX: usize = 253;

pub fn exception_text(code: u8) -> &'static str {
    match code {
        ILLEGAL_FUNCTION => "funktionen tillåts inte",
        ILLEGAL_ADDRESS => "adressen finns inte",
        ILLEGAL_VALUE => "ogiltigt värde",
        NO_SUCH_UNIT => "fel unit id",
        _ => "okänt fel",
    }
}

/// En förfrågan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// 1 (spolar) och 2 (diskreta ingångar).
    ReadBits { fc: u8, addr: u16, count: u16 },
    /// 3 (hållregister) och 4 (ingångsregister).
    ReadRegs { fc: u8, addr: u16, count: u16 },
    /// 5.
    WriteCoil { addr: u16, on: bool },
    /// 6.
    WriteReg { addr: u16, value: u16 },
    /// 15.
    WriteCoils { addr: u16, values: Vec<bool> },
    /// 16.
    WriteRegs { addr: u16, values: Vec<u16> },
}

fn word(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

impl Request {
    /// Tolkar en PDU. Felet är koden att svara med.
    pub fn parse(pdu: &[u8]) -> Result<Request, u8> {
        let fc = *pdu.first().ok_or(ILLEGAL_FUNCTION)?;
        if !matches!(fc, 1..=6 | 15 | 16) {
            return Err(ILLEGAL_FUNCTION);
        }
        let addr = word(pdu, 1).ok_or(ILLEGAL_VALUE)?;
        let second = word(pdu, 3).ok_or(ILLEGAL_VALUE)?;
        let exact = |n: usize| {
            if pdu.len() == n {
                Ok(())
            } else {
                Err(ILLEGAL_VALUE)
            }
        };
        let within = |n: u16, max: u16| {
            if (1..=max).contains(&n) {
                Ok(n)
            } else {
                Err(ILLEGAL_VALUE)
            }
        };
        // Området får inte gå förbi adress 65535.
        let fits = |count: u16| {
            if u32::from(addr) + u32::from(count) <= 65536 {
                Ok(())
            } else {
                Err(ILLEGAL_ADDRESS)
            }
        };
        match fc {
            1 | 2 => {
                exact(5)?;
                let count = within(second, 2000)?;
                fits(count)?;
                Ok(Request::ReadBits { fc, addr, count })
            }
            3 | 4 => {
                exact(5)?;
                let count = within(second, 125)?;
                fits(count)?;
                Ok(Request::ReadRegs { fc, addr, count })
            }
            5 => {
                exact(5)?;
                match second {
                    0xFF00 => Ok(Request::WriteCoil { addr, on: true }),
                    0 => Ok(Request::WriteCoil { addr, on: false }),
                    _ => Err(ILLEGAL_VALUE),
                }
            }
            6 => {
                exact(5)?;
                Ok(Request::WriteReg { addr, value: second })
            }
            15 => {
                let count = within(second, 1968)?;
                let bytes = usize::from(count).div_ceil(8);
                let n = *pdu.get(5).ok_or(ILLEGAL_VALUE)?;
                if usize::from(n) != bytes {
                    return Err(ILLEGAL_VALUE);
                }
                exact(6 + bytes)?;
                fits(count)?;
                Ok(Request::WriteCoils {
                    addr,
                    values: unpack(&pdu[6..], count),
                })
            }
            _ => {
                let count = within(second, 123)?;
                let bytes = usize::from(count) * 2;
                let n = *pdu.get(5).ok_or(ILLEGAL_VALUE)?;
                if usize::from(n) != bytes {
                    return Err(ILLEGAL_VALUE);
                }
                exact(6 + bytes)?;
                fits(count)?;
                let values = pdu[6..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                Ok(Request::WriteRegs { addr, values })
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let head = |fc: u8, a: u16, b: u16| {
            let mut v = vec![fc];
            v.extend(a.to_be_bytes());
            v.extend(b.to_be_bytes());
            v
        };
        match self {
            Request::ReadBits { fc, addr, count } | Request::ReadRegs { fc, addr, count } => {
                head(*fc, *addr, *count)
            }
            Request::WriteCoil { addr, on } => head(5, *addr, if *on { 0xFF00 } else { 0 }),
            Request::WriteReg { addr, value } => head(6, *addr, *value),
            Request::WriteCoils { addr, values } => {
                let mut v = head(15, *addr, values.len() as u16);
                let bytes = pack(values);
                v.push(bytes.len() as u8);
                v.extend(bytes);
                v
            }
            Request::WriteRegs { addr, values } => {
                let mut v = head(16, *addr, values.len() as u16);
                v.push((values.len() * 2) as u8);
                for x in values {
                    v.extend(x.to_be_bytes());
                }
                v
            }
        }
    }

    pub fn fc(&self) -> u8 {
        match self {
            Request::ReadBits { fc, .. } | Request::ReadRegs { fc, .. } => *fc,
            Request::WriteCoil { .. } => 5,
            Request::WriteReg { .. } => 6,
            Request::WriteCoils { .. } => 15,
            Request::WriteRegs { .. } => 16,
        }
    }

    pub fn addr(&self) -> u16 {
        match self {
            Request::ReadBits { addr, .. }
            | Request::ReadRegs { addr, .. }
            | Request::WriteCoil { addr, .. }
            | Request::WriteReg { addr, .. }
            | Request::WriteCoils { addr, .. }
            | Request::WriteRegs { addr, .. } => *addr,
        }
    }

    pub fn count(&self) -> u16 {
        match self {
            Request::ReadBits { count, .. } | Request::ReadRegs { count, .. } => *count,
            Request::WriteCoil { .. } | Request::WriteReg { .. } => 1,
            Request::WriteCoils { values, .. } => values.len() as u16,
            Request::WriteRegs { values, .. } => values.len() as u16,
        }
    }

    /// Värdena som skrivs (tomt för läsning).
    pub fn values(&self) -> Vec<u16> {
        match self {
            Request::WriteCoil { on, .. } => vec![u16::from(*on)],
            Request::WriteReg { value, .. } => vec![*value],
            Request::WriteCoils { values, .. } => values.iter().map(|b| u16::from(*b)).collect(),
            Request::WriteRegs { values, .. } => values.clone(),
            _ => Vec::new(),
        }
    }
}

pub fn is_write(fc: u8) -> bool {
    matches!(fc, 5 | 6 | 15 | 16)
}

pub fn pack(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|c| {
            c.iter()
                .enumerate()
                .fold(0u8, |a, (i, b)| a | (u8::from(*b) << i))
        })
        .collect()
}

pub fn unpack(bytes: &[u8], count: u16) -> Vec<bool> {
    (0..usize::from(count))
        .map(|i| bytes.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1))
        .collect()
}

/// En ram: transaktion, unit id och PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub id: u16,
    pub unit: u8,
    pub pdu: Vec<u8>,
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(7 + self.pdu.len());
        v.extend(self.id.to_be_bytes());
        v.extend([0, 0]);
        v.extend(((self.pdu.len() + 1) as u16).to_be_bytes());
        v.push(self.unit);
        v.extend(&self.pdu);
        v
    }

    /// Felsvaret på ramen.
    pub fn exception(&self, code: u8) -> Frame {
        Frame {
            id: self.id,
            unit: self.unit,
            pdu: vec![self.pdu.first().copied().unwrap_or(0) | 0x80, code],
        }
    }
}

/// Läser en ram. `Ok(None)`: motparten stängde mellan två ramar. Fel protokoll
/// eller längd är ett fel, och då ska förbindelsen stängas.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<Frame>> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_string());
    let mut head = [0u8; 7];
    let mut got = 0;
    while got < head.len() {
        match r.read(&mut head[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(bad("ramen är avbruten")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let protocol = u16::from_be_bytes([head[2], head[3]]);
    let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
    if protocol != 0 || !(2..=PDU_MAX + 1).contains(&length) {
        return Err(bad("inte Modbus TCP"));
    }
    let mut pdu = vec![0; length - 1];
    r.read_exact(&mut pdu)?;
    Ok(Some(Frame {
        id: u16::from_be_bytes([head[0], head[1]]),
        unit: head[6],
        pdu,
    }))
}

/// Ett fel vid ett anrop.
#[derive(Debug)]
pub enum Error {
    /// Styrenheten (eller filtret) svarade med en felkod.
    Exception(u8),
    /// Nätet eller ett obegripligt svar.
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Exception(c) => write!(f, "felkod {c:02}: {}", exception_text(*c)),
            Error::Io(e) => match e.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => write!(f, "inget svar"),
                io::ErrorKind::ConnectionRefused => write!(f, "porten är stängd"),
                _ => write!(f, "{e}"),
            },
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

/// En klientförbindelse.
pub struct Client {
    stream: TcpStream,
    unit: u8,
    id: u16,
}

impl Client {
    pub fn connect(addr: SocketAddr, unit: u8, timeout: Duration) -> Result<Client, Error> {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Client { stream, unit, id: 0 })
    }

    /// Skickar förfrågan och ger svarets PDU.
    fn call(&mut self, req: &Request) -> Result<Vec<u8>, Error> {
        self.id = self.id.wrapping_add(1);
        let frame = Frame {
            id: self.id,
            unit: self.unit,
            pdu: req.encode(),
        };
        self.stream.write_all(&frame.encode())?;
        let bad = || Error::Io(io::Error::new(io::ErrorKind::InvalidData, "obegripligt svar"));
        let answer = read_frame(&mut self.stream)?
            .ok_or_else(|| Error::Io(io::Error::other("förbindelsen stängdes")))?;
        let fc = req.fc();
        match answer.pdu.as_slice() {
            [f, code] if *f == fc | 0x80 => Err(Error::Exception(*code)),
            [f, ..] if *f == fc && answer.id == self.id => Ok(answer.pdu),
            _ => Err(bad()),
        }
    }

    /// Läser eller skriver. Ger värdena (bitar som 0 och 1), tomt efter en skrivning.
    pub fn send(&mut self, req: &Request) -> Result<Vec<u16>, Error> {
        let pdu = self.call(req)?;
        let short = || Error::Io(io::Error::new(io::ErrorKind::InvalidData, "för kort svar"));
        match req {
            Request::ReadBits { count, .. } => {
                let data = pdu.get(2..).ok_or_else(short)?;
                if data.len() != usize::from(*count).div_ceil(8) {
                    return Err(short());
                }
                Ok(unpack(data, *count).into_iter().map(u16::from).collect())
            }
            Request::ReadRegs { count, .. } => {
                let data = pdu.get(2..).ok_or_else(short)?;
                if data.len() != usize::from(*count) * 2 {
                    return Err(short());
                }
                Ok(data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect())
            }
            _ => Ok(Vec::new()),
        }
    }
}
