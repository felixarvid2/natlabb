//! En liten MQTT 3.1.1-klient: CONNECT, SUBSCRIBE, PUBLISH (QoS 0 och 1),
//! PING, keepalive och sista viljan, med eller utan TLS. Bara det som
//! IoT-enheterna och regelmotorn behöver (se `crate::iot::agent`).

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};

/// Största paketet som tas emot (mäklaren ska inte kunna fylla minnet).
const PACKET_MAX: usize = 64 * 1024;
/// Så länge en anslutning eller en kvittens får ta.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Längsta väntan i ett enskilt `read`.
const TICK: Duration = Duration::from_millis(200);

/// Ett mottaget meddelande.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    pub payload: Vec<u8>,
    pub retained: bool,
}

/// Sista viljan: mäklaren publicerar den när klienten försvinner utan att säga adjö.
pub struct Will<'a> {
    pub topic: &'a str,
    pub payload: &'a str,
}

/// Så ansluter klienten.
pub struct Options<'a> {
    pub addr: IpAddr,
    /// Adressen som mäklarens certifikat ska gälla.
    pub tls_name: IpAddr,
    pub port: u16,
    /// Certifikatutfärdarens fil. `None` = utan TLS.
    pub ca: Option<&'a Path>,
    pub client_id: &'a str,
    /// Tom = anonym.
    pub user: &'a str,
    pub password: &'a str,
    pub keepalive: u16,
    pub will: Option<Will<'a>>,
}

/// Ett avkodat paket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    ConnAck(u8),
    Publish { message: Message, qos: u8, id: u16 },
    PubAck(u16),
    SubAck(u16, Vec<u8>),
    PingResp,
    Other(u8),
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s);
}

/// Ett paket med typbyte och längd framför `body`.
pub fn frame(header: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![header];
    let mut n = body.len();
    loop {
        let mut b = (n % 128) as u8;
        n /= 128;
        if n > 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

pub fn connect_packet(o: &Options) -> Vec<u8> {
    let mut flags = 0x02u8;
    if o.will.is_some() {
        // Sista viljan med QoS 1 och retain.
        flags |= 0x04 | 0x08 | 0x20;
    }
    if !o.user.is_empty() {
        flags |= 0x80 | 0x40;
    }
    let mut body = Vec::new();
    put_str(&mut body, b"MQTT");
    body.push(4);
    body.push(flags);
    body.extend_from_slice(&o.keepalive.to_be_bytes());
    put_str(&mut body, o.client_id.as_bytes());
    if let Some(w) = &o.will {
        put_str(&mut body, w.topic.as_bytes());
        put_str(&mut body, w.payload.as_bytes());
    }
    if !o.user.is_empty() {
        put_str(&mut body, o.user.as_bytes());
        put_str(&mut body, o.password.as_bytes());
    }
    frame(0x10, &body)
}

pub fn publish_packet(topic: &str, payload: &[u8], qos: u8, retain: bool, id: u16) -> Vec<u8> {
    let mut body = Vec::new();
    put_str(&mut body, topic.as_bytes());
    if qos > 0 {
        body.extend_from_slice(&id.to_be_bytes());
    }
    body.extend_from_slice(payload);
    frame(0x30 | (qos << 1) | u8::from(retain), &body)
}

pub fn subscribe_packet(id: u16, filters: &[&str]) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    for f in filters {
        put_str(&mut body, f.as_bytes());
        body.push(1);
    }
    frame(0x82, &body)
}

/// Plockar nästa hela paket ur `buf`. `None` = det behövs fler byte.
pub fn take_packet(buf: &mut Vec<u8>) -> anyhow::Result<Option<Packet>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let mut len = 0usize;
    let mut used = 1;
    loop {
        let Some(&b) = buf.get(used) else {
            return Ok(None);
        };
        len += usize::from(b & 0x7f) << (7 * (used - 1));
        used += 1;
        if b & 0x80 == 0 {
            break;
        }
        ensure!(used <= 4, "för lång längd i ett paket");
    }
    ensure!(len <= PACKET_MAX, "för stort paket");
    if buf.len() < used + len {
        return Ok(None);
    }
    let header = buf[0];
    let body: Vec<u8> = buf.drain(..used + len).skip(used).collect();
    Ok(Some(decode(header, &body)?))
}

fn decode(header: u8, body: &[u8]) -> anyhow::Result<Packet> {
    let u16_at = |i: usize| -> anyhow::Result<u16> {
        let b = body.get(i..i + 2).context("för kort paket")?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    };
    Ok(match header >> 4 {
        2 => Packet::ConnAck(*body.get(1).context("för kort CONNACK")?),
        3 => {
            let qos = (header >> 1) & 3;
            ensure!(qos < 2, "QoS 2 stöds inte");
            let n = usize::from(u16_at(0)?);
            let topic = body.get(2..2 + n).context("för kort PUBLISH")?;
            let mut at = 2 + n;
            let mut id = 0;
            if qos > 0 {
                id = u16_at(at)?;
                at += 2;
            }
            Packet::Publish {
                message: Message {
                    topic: String::from_utf8_lossy(topic).into_owned(),
                    payload: body.get(at..).context("för kort PUBLISH")?.to_vec(),
                    retained: header & 1 != 0,
                },
                qos,
                id,
            }
        }
        4 => Packet::PubAck(u16_at(0)?),
        9 => Packet::SubAck(u16_at(0)?, body.get(2..).unwrap_or_default().to_vec()),
        13 => Packet::PingResp,
        t => Packet::Other(t),
    })
}

/// Vad CONNACK:s returkod betyder.
pub fn refusal(code: u8) -> &'static str {
    match code {
        1 => "fel protokollversion",
        2 => "klientnamnet godtas inte",
        3 => "mäklaren är inte tillgänglig",
        4 => "fel användare eller lösenord",
        5 => "inte behörig (fel användare eller lösenord, eller anonym anslutning avstängd)",
        _ => "okänt fel",
    }
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// En öppen anslutning.
pub struct Client {
    stream: Box<dyn Stream>,
    buf: Vec<u8>,
    /// Meddelanden som kom medan en kvittens väntades.
    queue: std::collections::VecDeque<Message>,
    next_id: u16,
    keepalive: Duration,
    sent: Instant,
    heard: Instant,
    pinged: Instant,
}

fn tls(o: &Options, ca: &Path, tcp: TcpStream) -> anyhow::Result<Box<dyn Stream>> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca)
        .map_err(|e| anyhow::anyhow!("kunde inte läsa labbets CA {}: {e}", ca.display()))?
    {
        roots.add(c.map_err(|e| anyhow::anyhow!("felaktigt CA-certifikat: {e}"))?)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::IpAddress(o.tls_name.into());
    let conn = rustls::ClientConnection::new(Arc::new(config), name)?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    // Handskakningen nu, så att ett certifikatfel syns direkt.
    stream
        .conn
        .complete_io(&mut stream.sock)
        .context("TLS-handskakningen misslyckades")?;
    Ok(Box::new(stream))
}

impl Client {
    pub fn connect(o: &Options) -> anyhow::Result<Client> {
        let tcp = TcpStream::connect_timeout(&SocketAddr::new(o.addr, o.port), TIMEOUT)
            .with_context(|| format!("kunde inte ansluta till {}:{}", o.addr, o.port))?;
        tcp.set_read_timeout(Some(TIMEOUT))?;
        tcp.set_write_timeout(Some(TIMEOUT))?;
        let fast = tcp.try_clone()?;
        let stream: Box<dyn Stream> = match o.ca {
            Some(ca) => tls(o, ca, tcp)?,
            None => Box::new(tcp),
        };
        fast.set_read_timeout(Some(TICK))?;
        let mut c = Client {
            stream,
            buf: Vec::new(),
            queue: Default::default(),
            next_id: 0,
            keepalive: Duration::from_secs(u64::from(o.keepalive.max(1))),
            sent: Instant::now(),
            heard: Instant::now(),
            pinged: Instant::now(),
        };
        c.send(&connect_packet(o))?;
        let end = Instant::now() + TIMEOUT;
        loop {
            match c.read_packet()? {
                Some(Packet::ConnAck(0)) => return Ok(c),
                Some(Packet::ConnAck(code)) => bail!("mäklaren nekade: {}", refusal(code)),
                _ => ensure!(Instant::now() < end, "mäklaren svarade inte"),
            }
        }
    }

    fn send(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        self.stream.write_all(packet)?;
        self.stream.flush()?;
        self.sent = Instant::now();
        Ok(())
    }

    /// Ett paket om det redan finns eller kommer inom en kort stund.
    fn read_packet(&mut self) -> anyhow::Result<Option<Packet>> {
        if let Some(p) = take_packet(&mut self.buf)? {
            return Ok(Some(p));
        }
        let mut chunk = [0u8; 4096];
        match self.stream.read(&mut chunk) {
            Ok(0) => bail!("mäklaren stängde anslutningen"),
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                self.heard = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
        take_packet(&mut self.buf)
    }

    fn id(&mut self) -> u16 {
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        self.next_id
    }

    /// Väntar på `done` och sparar meddelanden som kommer under tiden.
    fn wait(&mut self, done: impl Fn(&Packet) -> bool) -> anyhow::Result<Packet> {
        let end = Instant::now() + TIMEOUT;
        loop {
            match self.read_packet()? {
                Some(p) if done(&p) => return Ok(p),
                Some(p) => self.handle(p)?,
                None => {}
            }
            ensure!(Instant::now() < end, "mäklaren kvitterade inte");
        }
    }

    fn handle(&mut self, p: Packet) -> anyhow::Result<()> {
        if let Packet::Publish { message, qos, id } = p {
            if qos == 1 {
                self.send(&frame(0x40, &id.to_be_bytes()))?;
            }
            self.queue.push_back(message);
        }
        Ok(())
    }

    /// Publicerar. Med QoS 1 väntas på mäklarens kvittens.
    pub fn publish(&mut self, topic: &str, payload: &[u8], qos: u8, retain: bool) -> anyhow::Result<()> {
        let id = self.id();
        self.send(&publish_packet(topic, payload, qos, retain, id))?;
        if qos > 0 {
            self.wait(|p| *p == Packet::PubAck(id))?;
        }
        Ok(())
    }

    /// Prenumererar. Fel om mäklaren nekar något av filtren.
    pub fn subscribe(&mut self, filters: &[&str]) -> anyhow::Result<()> {
        let id = self.id();
        self.send(&subscribe_packet(id, filters))?;
        let got = self.wait(|p| matches!(p, Packet::SubAck(i, _) if *i == id))?;
        if let Packet::SubAck(_, codes) = got {
            ensure!(!codes.contains(&0x80), "mäklaren nekade prenumerationen");
        }
        Ok(())
    }

    /// Nästa meddelande, om något kommer inom en kort stund. Håller
    /// anslutningen vid liv och säger till när den är död.
    pub fn poll(&mut self) -> anyhow::Result<Option<Message>> {
        if let Some(m) = self.queue.pop_front() {
            return Ok(Some(m));
        }
        // Den som ofta skickar med QoS 0 får inga svar. Då behövs PING för att
        // höra om mäklaren lever, inte bara för att mäklaren ska höra oss.
        let half = self.keepalive / 2;
        if self.pinged.elapsed() >= half && (self.sent.elapsed() >= half || self.heard.elapsed() >= half) {
            self.send(&frame(0xC0, &[]))?;
            self.pinged = Instant::now();
        }
        ensure!(
            self.heard.elapsed() < self.keepalive * 3 / 2,
            "mäklaren har inte hörts av"
        );
        if let Some(p) = self.read_packet()? {
            self.handle(p)?;
        }
        Ok(self.queue.pop_front())
    }

    /// Säger adjö, så att sista viljan inte publiceras.
    pub fn disconnect(mut self) {
        let _ = self.send(&frame(0xE0, &[]));
    }
}

/// Passar ämnet filtret (`+` är en nivå, `#` resten)?
pub fn matches(filter: &str, topic: &str) -> bool {
    let mut f = filter.split('/');
    let mut t = topic.split('/');
    // `$`-ämnen matchas inte av jokertecken överst.
    if topic.starts_with('$') && (filter.starts_with('+') || filter.starts_with('#')) {
        return false;
    }
    loop {
        match (f.next(), t.next()) {
            (Some("#"), _) => return true,
            (Some("+"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}
