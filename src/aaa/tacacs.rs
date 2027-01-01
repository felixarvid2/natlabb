//! TACACS+ (RFC 8907): paketen, för både klienten och servern. Allt som läses
//! har fasta längdgränser och fel ger `None`, aldrig panik.

use crate::mstp::md5;

/// Högsta versionsnibble (12) och mindre version 0 (ASCII) eller 1 (PAP).
pub const VERSION: u8 = 0xc0;
pub const VERSION_PAP: u8 = 0xc1;
pub const AUTHEN: u8 = 1;
pub const AUTHOR: u8 = 2;
pub const ACCT: u8 = 3;
/// Okrypterat innehåll: tas aldrig emot.
pub const UNENCRYPTED: u8 = 1;
/// Längsta innehåll som tas emot.
pub const BODY_MAX: usize = 4096;
pub const HEADER: usize = 12;

pub const LOGIN: u8 = 1;
pub const TYPE_ASCII: u8 = 1;
pub const TYPE_PAP: u8 = 2;
pub const SERVICE_LOGIN: u8 = 1;
pub const METHOD_TACACS: u8 = 6;

pub const STATUS_PASS: u8 = 1;
pub const STATUS_FAIL: u8 = 2;
pub const STATUS_GETUSER: u8 = 4;
pub const STATUS_GETPASS: u8 = 5;
pub const STATUS_ERROR: u8 = 7;
pub const NOECHO: u8 = 1;

pub const AUTHOR_PASS_ADD: u8 = 1;
pub const AUTHOR_PASS_REPL: u8 = 2;
pub const AUTHOR_FAIL: u8 = 0x10;
pub const AUTHOR_ERROR: u8 = 0x11;

pub const ACCT_START: u8 = 2;
pub const ACCT_STOP: u8 = 4;
pub const ACCT_SUCCESS: u8 = 1;
pub const ACCT_ERROR: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Header {
    pub version: u8,
    pub kind: u8,
    pub seq: u8,
    pub flags: u8,
    pub session: u32,
    pub length: u32,
}

impl Header {
    /// Rubriken, om den är av rätt version och inte för stor.
    pub fn parse(b: &[u8; HEADER]) -> Option<Header> {
        let h = Header {
            version: b[0],
            kind: b[1],
            seq: b[2],
            flags: b[3],
            session: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            length: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        };
        (h.version & 0xf0 == VERSION
            && h.version & 0x0f <= 1
            && (AUTHEN..=ACCT).contains(&h.kind)
            && h.flags & UNENCRYPTED == 0
            && h.length as usize <= BODY_MAX)
            .then_some(h)
    }
}

/// Döljer (eller visar) innehållet: XOR med MD5-kedjan.
pub fn obfuscate(body: &mut [u8], h: &Header, key: &str) {
    let mut seed = h.session.to_be_bytes().to_vec();
    seed.extend(key.as_bytes());
    seed.extend([h.version, h.seq]);
    let mut block = md5(&seed);
    for chunk in body.chunks_mut(16) {
        for (b, p) in chunk.iter_mut().zip(block) {
            *b ^= p;
        }
        let mut next = seed.clone();
        next.extend(block);
        block = md5(&next);
    }
}

/// Ett helt paket att skicka.
pub fn packet(version: u8, kind: u8, seq: u8, session: u32, key: &str, body: &[u8]) -> Vec<u8> {
    let h = Header {
        version,
        kind,
        seq,
        flags: 0,
        session,
        length: body.len() as u32,
    };
    let mut hidden = body.to_vec();
    obfuscate(&mut hidden, &h, key);
    let mut out = vec![version, kind, seq, 0];
    out.extend(session.to_be_bytes());
    out.extend((body.len() as u32).to_be_bytes());
    out.extend(hidden);
    out
}

/// Läser fält ur ett innehåll utan att gå utanför det.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|x| x[0])
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|x| usize::from(u16::from_be_bytes([x[0], x[1]])))
    }
    fn text(&mut self, n: usize) -> Option<String> {
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Kortar till högst `max` byte, mitt i inget tecken.
pub fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Authentication START.
#[derive(Debug, PartialEq)]
pub struct AuthenStart {
    pub action: u8,
    pub authen_type: u8,
    pub user: String,
    pub port: String,
    pub remote: String,
    pub data: Vec<u8>,
}

impl AuthenStart {
    pub fn encode(&self, priv_lvl: u8) -> Vec<u8> {
        let (user, port, remote) = (cut(&self.user, 255), cut(&self.port, 255), cut(&self.remote, 255));
        let data = &self.data[..self.data.len().min(255)];
        let mut b = vec![
            self.action,
            priv_lvl,
            self.authen_type,
            SERVICE_LOGIN,
            user.len() as u8,
            port.len() as u8,
            remote.len() as u8,
            data.len() as u8,
        ];
        b.extend(user.as_bytes());
        b.extend(port.as_bytes());
        b.extend(remote.as_bytes());
        b.extend(data);
        b
    }

    pub fn parse(body: &[u8]) -> Option<AuthenStart> {
        let mut r = Reader(body);
        let action = r.u8()?;
        let _priv = r.u8()?;
        let authen_type = r.u8()?;
        let _service = r.u8()?;
        let (u, p, m, d) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        let out = AuthenStart {
            action,
            authen_type,
            user: r.text(u.into())?,
            port: r.text(p.into())?,
            remote: r.text(m.into())?,
            data: r.take(d.into())?.to_vec(),
        };
        r.end()?;
        Some(out)
    }
}

/// Authentication REPLY: status, flaggor och ett meddelande.
pub fn authen_reply(status: u8, flags: u8, message: &str) -> Vec<u8> {
    let message = cut(message, 255);
    let mut b = vec![status, flags];
    b.extend((message.len() as u16).to_be_bytes());
    b.extend(0u16.to_be_bytes());
    b.extend(message.as_bytes());
    b
}

pub fn parse_authen_reply(body: &[u8]) -> Option<u8> {
    let mut r = Reader(body);
    let status = r.u8()?;
    let _flags = r.u8()?;
    let (m, d) = (r.u16()?, r.u16()?);
    r.take(m)?;
    r.take(d)?;
    r.end()?;
    Some(status)
}

/// Authentication CONTINUE: det användaren skrev, och om det avbröts.
pub fn parse_continue(body: &[u8]) -> Option<(String, bool)> {
    let mut r = Reader(body);
    let (m, d) = (r.u16()?, r.u16()?);
    let flags = r.u8()?;
    let message = r.text(m)?;
    r.take(d)?;
    r.end()?;
    Some((message, flags & 1 != 0))
}

#[cfg(test)]
pub fn authen_continue(message: &str) -> Vec<u8> {
    let mut b = (message.len() as u16).to_be_bytes().to_vec();
    b.extend([0, 0, 0]);
    b.extend(message.as_bytes());
    b
}

/// Det authorization och accounting har gemensamt.
#[derive(Debug, Default, PartialEq)]
pub struct Request {
    pub user: String,
    pub port: String,
    pub remote: String,
    pub args: Vec<String>,
}

impl Request {
    fn encode(&self, priv_lvl: u8, out: &mut Vec<u8>) {
        let (user, port, remote) = (cut(&self.user, 255), cut(&self.port, 255), cut(&self.remote, 255));
        let args: Vec<&str> = self.args.iter().take(255).map(|a| cut(a, 255)).collect();
        out.extend([
            METHOD_TACACS,
            priv_lvl,
            TYPE_PAP,
            SERVICE_LOGIN,
            user.len() as u8,
            port.len() as u8,
            remote.len() as u8,
            args.len() as u8,
        ]);
        out.extend(args.iter().map(|a| a.len() as u8));
        out.extend(user.as_bytes());
        out.extend(port.as_bytes());
        out.extend(remote.as_bytes());
        for a in args {
            out.extend(a.as_bytes());
        }
    }

    fn read(r: &mut Reader<'_>) -> Option<Request> {
        r.take(4)?;
        let (u, p, m, n) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        let lengths: Vec<usize> = r.take(n.into())?.iter().map(|l| usize::from(*l)).collect();
        let mut out = Request {
            user: r.text(u.into())?,
            port: r.text(p.into())?,
            remote: r.text(m.into())?,
            args: Vec::new(),
        };
        for l in lengths {
            out.args.push(r.text(l)?);
        }
        r.end()?;
        Some(out)
    }

    pub fn authorization(&self, priv_lvl: u8) -> Vec<u8> {
        let mut b = Vec::new();
        self.encode(priv_lvl, &mut b);
        b
    }

    pub fn accounting(&self, flags: u8, priv_lvl: u8) -> Vec<u8> {
        let mut b = vec![flags];
        self.encode(priv_lvl, &mut b);
        b
    }

    pub fn parse_authorization(body: &[u8]) -> Option<Request> {
        Request::read(&mut Reader(body))
    }

    pub fn parse_accounting(body: &[u8]) -> Option<(u8, Request)> {
        let mut r = Reader(body);
        let flags = r.u8()?;
        Some((flags, Request::read(&mut r)?))
    }

    /// Värdet för argumentet `name` (`name=v` eller `name*v`).
    pub fn arg(&self, name: &str) -> Option<&str> {
        self.args.iter().find_map(|a| {
            let rest = a.strip_prefix(name)?;
            rest.strip_prefix('=').or_else(|| rest.strip_prefix('*'))
        })
    }

    /// Kommandot: `cmd` och varje `cmd-arg` utom `<cr>`.
    pub fn command(&self) -> String {
        let mut out = self.arg("cmd").unwrap_or_default().to_string();
        for a in &self.args {
            if let Some(v) = a.strip_prefix("cmd-arg=").filter(|v| *v != "<cr>") {
                out.push(' ');
                out.push_str(v);
            }
        }
        out
    }
}

/// Authorization RESPONSE.
pub fn author_reply(status: u8, args: &[String]) -> Vec<u8> {
    let mut b = vec![status, args.len() as u8, 0, 0, 0, 0];
    b.extend(args.iter().map(|a| a.len() as u8));
    for a in args {
        b.extend(a.as_bytes());
    }
    b
}

pub fn parse_author_reply(body: &[u8]) -> Option<(u8, Vec<String>)> {
    let mut r = Reader(body);
    let status = r.u8()?;
    let n = r.u8()?;
    let (m, d) = (r.u16()?, r.u16()?);
    let lengths: Vec<usize> = r.take(n.into())?.iter().map(|l| usize::from(*l)).collect();
    r.take(m)?;
    r.take(d)?;
    let mut args = Vec::new();
    for l in lengths {
        args.push(r.text(l)?);
    }
    r.end()?;
    Some((status, args))
}

/// Accounting REPLY.
pub fn acct_reply(status: u8) -> Vec<u8> {
    vec![0, 0, 0, 0, status]
}

pub fn parse_acct_reply(body: &[u8]) -> Option<u8> {
    let mut r = Reader(body);
    let (m, d) = (r.u16()?, r.u16()?);
    let status = r.u8()?;
    r.take(m)?;
    r.take(d)?;
    r.end()?;
    Some(status)
}
