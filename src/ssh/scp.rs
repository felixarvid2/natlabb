//! `scp` till enheten: bara de virtuella filerna `running-config` (läsa och
//! slå ihop) och `startup-config` (läsa). Inga filer på datorn går att nå.
//! Både SFTP (moderna `scp`) och det äldre protokollet (`scp -O`).
//!
//! Vad som läses och skrivs går genom [`Files`], som kör kommandoraden.

/// Största fil i någon riktning.
pub const FILE_MAX: usize = 256 * 1024;
/// Längsta SFTP-paket som tas emot.
const PACKET_MAX: usize = 70 * 1024;
const HANDLES_MAX: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name {
    Running,
    Startup,
}

impl Name {
    pub fn text(self) -> &'static str {
        match self {
            Name::Running => "running-config",
            Name::Startup => "startup-config",
        }
    }
}

/// Filnamnet klienten gav. Bara de två namnen, med eventuellt `/` eller `./`.
pub fn name(path: &str) -> Option<Name> {
    let p = path.strip_prefix("./").unwrap_or(path);
    match p.strip_prefix('/').unwrap_or(p) {
        "running-config" => Some(Name::Running),
        "startup-config" => Some(Name::Startup),
        _ => None,
    }
}

/// Det bakom de virtuella filerna.
pub trait Files {
    fn read(&mut self, name: Name) -> Result<Vec<u8>, String>;
    /// Slå ihop `data` med running-config.
    fn write(&mut self, name: Name, data: &[u8]) -> Result<(), String>;
}

// ------------------------------------------------------------ scp -f / -t

/// `scp [flaggor] {-f|-t} [--] NAMN` ur ett `exec`: riktningen (`true` =
/// klienten skickar) och namnet. `None` om det inte är `scp` alls.
pub fn command(line: &str) -> Option<Result<(bool, Name), String>> {
    let mut words = line.split_whitespace();
    if words.next() != Some("scp") {
        return None;
    }
    let (mut sink, mut path, mut options) = (None, None, true);
    for w in words {
        match w {
            "--" if options => options = false,
            "-f" if options => sink = Some(false),
            "-t" if options => sink = Some(true),
            "-v" | "-p" | "-q" | "-d" if options => {}
            w if options && w.starts_with('-') => return Some(Err("scp: flaggan stöds inte".into())),
            w if path.is_none() => path = Some(w),
            _ => return Some(Err("scp: en fil i taget".into())),
        }
    }
    Some(match (sink, path.and_then(name)) {
        (Some(s), Some(n)) => Ok((s, n)),
        _ => Err("scp: bara running-config och startup-config".into()),
    })
}

/// Byte in och ut för det äldre protokollet.
pub struct Stream<'a> {
    pub input: &'a mut dyn FnMut() -> Option<Vec<u8>>,
    pub output: &'a mut dyn FnMut(Vec<u8>),
    pub buffer: Vec<u8>,
}

impl Stream<'_> {
    fn fill(&mut self, n: usize) -> Option<()> {
        while self.buffer.len() < n {
            let more = (self.input)()?;
            self.buffer.extend(more);
        }
        Some(())
    }

    fn byte(&mut self) -> Option<u8> {
        self.fill(1)?;
        Some(self.buffer.remove(0))
    }

    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(i) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=i).collect();
                return String::from_utf8(line[..i].to_vec()).ok();
            }
            if self.buffer.len() > 1024 {
                return None;
            }
            let more = (self.input)()?;
            self.buffer.extend(more);
        }
    }

    fn error(&mut self, message: &str) {
        let mut out = vec![1];
        out.extend(format!("scp: {message}\n").into_bytes());
        (self.output)(out);
    }
}

/// `scp -f`: klienten hämtar. Ger utgångsstatus.
pub fn source(s: &mut Stream<'_>, files: &mut dyn Files, name: Name) -> u32 {
    if s.byte() != Some(0) {
        return 1;
    }
    let data = match files.read(name) {
        Ok(d) if d.len() <= FILE_MAX => d,
        Ok(_) => {
            s.error("filen är för stor");
            return 1;
        }
        Err(e) => {
            s.error(&e);
            return 1;
        }
    };
    (s.output)(format!("C0600 {} {}\n", data.len(), name.text()).into_bytes());
    if s.byte() != Some(0) {
        return 1;
    }
    (s.output)(data);
    (s.output)(vec![0]);
    u32::from(s.byte() != Some(0))
}

/// `scp -t`: klienten skickar.
pub fn sink(s: &mut Stream<'_>, files: &mut dyn Files, name_wanted: Name) -> u32 {
    (s.output)(vec![0]);
    let Some(mut head) = s.line() else { return 1 };
    // `scp -p` skickar tiderna först.
    if head.starts_with('T') {
        (s.output)(vec![0]);
        let Some(next) = s.line() else { return 1 };
        head = next;
    }
    let mut parts = head.split(' ');
    let size = parts
        .nth(1)
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|n| head.starts_with('C') && *n <= FILE_MAX);
    let Some(size) = size else {
        s.error("bara en vanlig fil på högst 256 KiB");
        return 1;
    };
    (s.output)(vec![0]);
    if s.fill(size).is_none() {
        return 1;
    }
    let data: Vec<u8> = s.buffer.drain(..size).collect();
    if s.byte() != Some(0) {
        return 1;
    }
    match files.write(name_wanted, &data) {
        Ok(()) => {
            (s.output)(vec![0]);
            0
        }
        Err(e) => {
            s.error(&e);
            1
        }
    }
}

// ------------------------------------------------------------------- SFTP

const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const LSTAT: u8 = 7;
const FSTAT: u8 = 8;
const SETSTAT: u8 = 9;
const FSETSTAT: u8 = 10;
const REALPATH: u8 = 16;
const STAT: u8 = 17;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;
const ATTRS: u8 = 105;

const OK: u32 = 0;
const EOF: u32 = 1;
const NO_SUCH_FILE: u32 = 2;
const DENIED: u32 = 3;
const FAILURE: u32 = 4;
const BAD_MESSAGE: u32 = 5;
const UNSUPPORTED: u32 = 8;

const PFLAG_WRITE: u32 = 2;

struct Handle {
    id: u32,
    name: Name,
    write: bool,
    data: Vec<u8>,
}

/// En SFTP-session.
#[derive(Default)]
pub struct Sftp {
    buffer: Vec<u8>,
    handles: Vec<Handle>,
    next: u32,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from(self.u32()?) << 32 | u64::from(self.u32()?))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.string()?).ok()
    }
    fn handle(&mut self) -> Option<u32> {
        let h = self.string()?;
        Some(u32::from_be_bytes(h.try_into().ok()?))
    }
}

fn message(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let mut out = ((body.len() + 5) as u32).to_be_bytes().to_vec();
    out.push(kind);
    out.extend(id.to_be_bytes());
    out.extend(body);
    out
}

fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend(s);
}

fn status(id: u32, code: u32, text: &str) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    string(&mut body, text.as_bytes());
    string(&mut body, b"");
    message(STATUS, id, &body)
}

/// Attribut: storlek och rättigheter.
fn attrs(size: u64, mode: u32) -> Vec<u8> {
    let mut out = 5u32.to_be_bytes().to_vec();
    out.extend(size.to_be_bytes());
    out.extend(mode.to_be_bytes());
    out
}

const FILE_MODE: u32 = 0o100_600;
const DIR_MODE: u32 = 0o040_700;

fn root(path: &str) -> bool {
    matches!(path, "." | "/" | "/." | "")
}

impl Sftp {
    /// Byte från klienten. Svaren går till `out`. Ger `false` när sessionen
    /// ska stängas.
    pub fn feed(&mut self, data: &[u8], files: &mut dyn Files, out: &mut dyn FnMut(Vec<u8>)) -> bool {
        self.buffer.extend_from_slice(data);
        while let Some(head) = self.buffer.first_chunk::<4>() {
            let len = u32::from_be_bytes(*head) as usize;
            if !(1..=PACKET_MAX).contains(&len) {
                return false;
            }
            if self.buffer.len() < 4 + len {
                break;
            }
            let packet: Vec<u8> = self.buffer.drain(..4 + len).skip(4).collect();
            let kind = packet[0];
            let mut r = Reader(&packet[1..]);
            if kind == INIT {
                let mut body = 3u32.to_be_bytes().to_vec();
                let mut reply = ((body.len() + 1) as u32).to_be_bytes().to_vec();
                reply.push(VERSION);
                reply.append(&mut body);
                out(reply);
                continue;
            }
            let Some(id) = r.u32() else { return false };
            let reply = self
                .request(kind, id, &mut r, files)
                .unwrap_or_else(|| status(id, BAD_MESSAGE, "obegripligt"));
            out(reply);
        }
        true
    }

    fn request(&mut self, kind: u8, id: u32, r: &mut Reader<'_>, files: &mut dyn Files) -> Option<Vec<u8>> {
        Some(match kind {
            REALPATH => {
                let path = r.text()?;
                let full = match name(path) {
                    Some(n) => format!("/{}", n.text()),
                    None if root(path) => "/".into(),
                    None => return Some(status(id, NO_SUCH_FILE, "finns inte")),
                };
                let mut body = 1u32.to_be_bytes().to_vec();
                string(&mut body, full.as_bytes());
                string(&mut body, full.as_bytes());
                body.extend(attrs(0, if full == "/" { DIR_MODE } else { FILE_MODE }));
                message(NAME, id, &body)
            }
            STAT | LSTAT => {
                let path = r.text()?;
                if root(path) {
                    message(ATTRS, id, &attrs(0, DIR_MODE))
                } else if let Some(n) = name(path) {
                    match files.read(n) {
                        Ok(d) => message(ATTRS, id, &attrs(d.len() as u64, FILE_MODE)),
                        Err(e) => status(id, DENIED, &e),
                    }
                } else {
                    status(id, NO_SUCH_FILE, "bara running-config och startup-config")
                }
            }
            OPEN => {
                let path = r.text()?;
                let flags = r.u32()?;
                let Some(n) = name(path) else {
                    return Some(status(id, NO_SUCH_FILE, "bara running-config och startup-config"));
                };
                if self.handles.len() >= HANDLES_MAX {
                    return Some(status(id, FAILURE, "för många öppna filer"));
                }
                let write = flags & PFLAG_WRITE != 0;
                if write && n != Name::Running {
                    return Some(status(id, DENIED, "startup-config går bara att läsa"));
                }
                let data = if write {
                    Vec::new()
                } else {
                    match files.read(n) {
                        Ok(d) if d.len() <= FILE_MAX => d,
                        Ok(_) => return Some(status(id, FAILURE, "filen är för stor")),
                        Err(e) => return Some(status(id, DENIED, &e)),
                    }
                };
                self.next = self.next.wrapping_add(1);
                self.handles.push(Handle {
                    id: self.next,
                    name: n,
                    write,
                    data,
                });
                let mut body = Vec::new();
                string(&mut body, &self.next.to_be_bytes());
                message(HANDLE, id, &body)
            }
            CLOSE => {
                let h = r.handle()?;
                let Some(i) = self.handles.iter().position(|x| x.id == h) else {
                    return Some(status(id, FAILURE, "okänt handtag"));
                };
                let h = self.handles.remove(i);
                match h.write.then(|| files.write(h.name, &h.data)) {
                    Some(Err(e)) => status(id, FAILURE, &e),
                    _ => status(id, OK, ""),
                }
            }
            READ => {
                let h = r.handle()?;
                let (offset, len) = (r.u64()?, r.u32()?);
                let Some(h) = self.handles.iter().find(|x| x.id == h && !x.write) else {
                    return Some(status(id, FAILURE, "okänt handtag"));
                };
                let start = usize::try_from(offset).unwrap_or(usize::MAX).min(h.data.len());
                let end = start
                    .saturating_add((len as usize).min(32 * 1024))
                    .min(h.data.len());
                if start == end {
                    status(id, EOF, "")
                } else {
                    let mut body = Vec::new();
                    string(&mut body, &h.data[start..end]);
                    message(DATA, id, &body)
                }
            }
            WRITE => {
                let h = r.handle()?;
                let offset = r.u64()?;
                let data = r.string()?;
                let Some(h) = self.handles.iter_mut().find(|x| x.id == h && x.write) else {
                    return Some(status(id, FAILURE, "okänt handtag"));
                };
                let end = usize::try_from(offset)
                    .ok()
                    .and_then(|o| o.checked_add(data.len()))
                    .filter(|e| *e <= FILE_MAX);
                let Some(end) = end else {
                    // En för stor fil slås aldrig ihop till en del.
                    h.write = false;
                    return Some(status(id, FAILURE, "filen är för stor (högst 256 KiB)"));
                };
                if h.data.len() < end {
                    h.data.resize(end, 0);
                }
                h.data[end - data.len()..end].copy_from_slice(data);
                status(id, OK, "")
            }
            FSTAT => {
                let h = r.handle()?;
                match self.handles.iter().find(|x| x.id == h) {
                    Some(h) => message(ATTRS, id, &attrs(h.data.len() as u64, FILE_MODE)),
                    None => status(id, FAILURE, "okänt handtag"),
                }
            }
            // `scp -p`: tider och rättigheter har ingen verkan.
            SETSTAT | FSETSTAT => status(id, OK, ""),
            _ => status(id, UNSUPPORTED, "stöds inte"),
        })
    }
}
