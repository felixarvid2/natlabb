//! Det noderna inte kan skicka med rsyslog:
//!
//! - `natlabb siem-kalla` i en nods namnrymd läser brandväggens och
//!   access-listornas paket med nflog och följer nodens DHCP-logg.
//! - `natlabb siem-switch` utanför labbet läser switcharnas port
//!   security-rader ur kärnloggen och lämnar dem i SIEM:ets namnrymd (en
//!   switch har ingen adress).
//!
//! Båda skickar vanlig syslog och blir nobody efter starten.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use super::NFLOG_GROUP;
use super::event::clean;
use crate::flode::daemon;

/// Meddelanden per sekund; resten räknas och kastas.
const PER_SECOND: u32 = 100;
const PAYLOAD: u32 = 128;

/// Skickar syslograder till SIEM:et.
struct Sender {
    server: SocketAddr,
    udp: Option<UdpSocket>,
    tcp: Option<TcpStream>,
    node: String,
    window: Instant,
    sent: u32,
    dropped: u64,
}

impl Sender {
    fn new(server: SocketAddr, tcp: bool, node: &str) -> anyhow::Result<Sender> {
        let udp = (!tcp)
            .then(|| UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }))
            .transpose()?;
        Ok(Sender {
            server,
            udp,
            tcp: None,
            node: node.to_string(),
            window: Instant::now(),
            sent: 0,
            dropped: 0,
        })
    }

    fn raw(&mut self, line: &str) {
        if let Some(s) = &self.udp {
            // Ett SIEM som inte går att nå just nu är inget fel här.
            let _ = s.send_to(line.as_bytes(), self.server);
            return;
        }
        if self.tcp.is_none() {
            let wait = Duration::from_millis(500);
            self.tcp = TcpStream::connect_timeout(&self.server, wait).ok();
            if let Some(s) = &self.tcp {
                let _ = s.set_write_timeout(Some(wait));
            }
        }
        if let Some(s) = &mut self.tcp
            && s.write_all(format!("{line}\n").as_bytes()).is_err()
        {
            self.tcp = None;
        }
    }

    fn send(&mut self, app: &str, msg: &str) {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.window = Instant::now();
            self.sent = 0;
            if self.dropped > 0 {
                let n = std::mem::take(&mut self.dropped);
                let line = format!("<134>1 - {} {app} - - - {n} rader kastades", self.node);
                self.raw(&line);
            }
        }
        if self.sent >= PER_SECOND {
            self.dropped += 1;
            return;
        }
        self.sent += 1;
        let line = format!("<134>1 - {} {app} - - - {}", self.node, clean(msg, 600));
        self.raw(&line);
    }
}

// ---------------------------------------------------------------- nflog

const NFULNL_MSG_PACKET: u16 = 4 << 8;
const NFULNL_MSG_CONFIG: u16 = (4 << 8) | 1;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_IFINDEX_OUTDEV: u16 = 5;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;

fn config_message(seq: u32, attr: u16, data: &[u8]) -> Vec<u8> {
    let attr_len = 4 + data.len();
    let length = 16 + 4 + attr_len.next_multiple_of(4);
    let mut m = Vec::with_capacity(length);
    m.extend((length as u32).to_ne_bytes());
    m.extend(NFULNL_MSG_CONFIG.to_ne_bytes());
    // NLM_F_REQUEST | NLM_F_ACK
    m.extend(5u16.to_ne_bytes());
    m.extend(seq.to_ne_bytes());
    m.extend(0u32.to_ne_bytes());
    // nfgenmsg: familj, version och gruppen.
    m.extend([0, 0]);
    m.extend(NFLOG_GROUP.to_be_bytes());
    m.extend((attr_len as u16).to_ne_bytes());
    m.extend(attr.to_ne_bytes());
    m.extend_from_slice(data);
    m.resize(length, 0);
    m
}

fn receive(fd: i32, buffer: &mut [u8]) -> std::io::Result<usize> {
    // SAFETY: bufferten lever under anropet och längden stämmer.
    let n = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), libc::MSG_DONTWAIT) };
    usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
}

/// Ett uttag bundet till Nätlabbs nflog-grupp i den här namnrymden.
fn nflog_socket() -> anyhow::Result<OwnedFd> {
    // SAFETY: anropet rör inget minne.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        bail!("kunde inte öppna nflog: {}", std::io::Error::last_os_error());
    }
    // SAFETY: beskrivaren är ny och ägs bara här.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    daemon::socket_option(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 1 << 20);
    let mut mode = PAYLOAD.to_be_bytes().to_vec();
    // NFULNL_COPY_PACKET
    mode.extend([2, 0]);
    let mut buffer = [0u8; 4096];
    // Binda gruppen (kommando 1) och sedan begära paketets början.
    for (seq, attr, data) in [(1, 1u16, vec![1u8]), (2, 2u16, mode)] {
        let m = config_message(seq, attr, &data);
        // SAFETY: vektorn lever under anropet och längden stämmer.
        if unsafe { libc::send(fd, m.as_ptr().cast(), m.len(), 0) } < 0 {
            bail!("kunde inte binda nflog: {}", std::io::Error::last_os_error());
        }
        daemon::wait(&[fd], 2000);
        let n = receive(fd, &mut buffer).context("inget svar från nflog")?;
        // Svaret är ett NLMSG_ERROR med 0 när det gick bra.
        if n >= 20 && buffer[4..6] == 2u16.to_ne_bytes() && buffer[16..20] != [0; 4] {
            bail!(
                "nflog nekade: fel {}",
                -i32::from_ne_bytes([buffer[16], buffer[17], buffer[18], buffer[19]])
            );
        }
    }
    Ok(socket)
}

/// Ett loggat paket: prefixet, gränssnittens index och paketets början.
#[derive(Debug, Default, PartialEq)]
pub struct Logged {
    pub prefix: String,
    pub indev: u32,
    pub outdev: u32,
    pub packet: Vec<u8>,
}

/// Meddelandena i ett netlink-datagram.
pub fn nflog_parse(data: &[u8]) -> Vec<Logged> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 16 <= data.len() {
        let length = u32::from_ne_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as usize;
        if length < 16 || at + length > data.len() {
            break;
        }
        let kind = u16::from_ne_bytes([data[at + 4], data[at + 5]]);
        if kind == NFULNL_MSG_PACKET && length >= 20 {
            let mut l = Logged::default();
            let mut a = at + 20;
            while a + 4 <= at + length {
                let n = usize::from(u16::from_ne_bytes([data[a], data[a + 1]]));
                let t = u16::from_ne_bytes([data[a + 2], data[a + 3]]) & 0x3fff;
                if n < 4 || a + n > at + length {
                    break;
                }
                let v = &data[a + 4..a + n];
                let index = || v.try_into().map(u32::from_be_bytes).unwrap_or(0);
                match t {
                    NFULA_PREFIX => {
                        l.prefix = String::from_utf8_lossy(v).trim_end_matches('\0').to_string();
                    }
                    NFULA_IFINDEX_INDEV => l.indev = index(),
                    NFULA_IFINDEX_OUTDEV => l.outdev = index(),
                    NFULA_PAYLOAD => l.packet = v.to_vec(),
                    _ => {}
                }
                a += n.next_multiple_of(4);
            }
            out.push(l);
        }
        at += length.next_multiple_of(4);
    }
    out
}

/// Adresser, protokoll och portar ur början av ett IP-paket.
pub fn headers(p: &[u8]) -> Option<String> {
    let (src, dst, proto, rest): (IpAddr, IpAddr, u8, &[u8]) = match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let ihl = usize::from(p[0] & 15) * 4;
            let a = |i: usize| IpAddr::V4(Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]));
            // Ett senare fragment har inga portar.
            let fragment = u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0;
            let rest = if fragment {
                &[][..]
            } else {
                p.get(ihl..).unwrap_or(&[])
            };
            (a(12), a(16), p[9], rest)
        }
        6 if p.len() >= 40 => {
            let a = |i: usize| {
                let mut b = [0u8; 16];
                b.copy_from_slice(&p[i..i + 16]);
                IpAddr::V6(Ipv6Addr::from(b))
            };
            (a(8), a(24), p[6], &p[40..])
        }
        _ => return None,
    };
    let name = match proto {
        6 => "TCP".to_string(),
        17 => "UDP".to_string(),
        1 => "ICMP".to_string(),
        58 => "ICMPv6".to_string(),
        n => n.to_string(),
    };
    let mut s = format!("SRC={src} DST={dst} PROTO={name}");
    if matches!(proto, 6 | 17) && rest.len() >= 4 {
        s.push_str(&format!(
            " SPT={} DPT={}",
            u16::from_be_bytes([rest[0], rest[1]]),
            u16::from_be_bytes([rest[2], rest[3]])
        ));
    }
    Some(s)
}

fn interface(index: u32) -> String {
    if index == 0 {
        return String::new();
    }
    let mut name = [0u8; libc::IF_NAMESIZE];
    // SAFETY: bufferten är så stor som anropet kräver.
    let p = unsafe { libc::if_indextoname(index, name.as_mut_ptr().cast()) };
    if p.is_null() {
        return index.to_string();
    }
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// Meddelandet för ett loggat paket. Prefixet är `siem VERDIKT REGEL`.
pub fn packet_message(l: &Logged) -> Option<String> {
    let mut w = l.prefix.split_whitespace();
    if w.next()? != "siem" {
        return None;
    }
    let (verdict, rule) = (w.next()?, w.next()?);
    Some(format!(
        "verdict={verdict} rule={rule} {} IN={} OUT={}",
        headers(&l.packet)?,
        interface(l.indev),
        interface(l.outdev)
    ))
}

// ---------------------------------------------------------------- källorna

/// En loggfil som följs rad för rad.
struct Tail {
    file: File,
    position: u64,
    partial: String,
}

impl Tail {
    fn lines(&mut self) -> Vec<String> {
        // En tömd fil läses om från början.
        if self.file.metadata().is_ok_and(|m| m.len() < self.position) {
            self.position = 0;
            self.partial.clear();
        }
        let mut data = Vec::new();
        if self.file.seek(SeekFrom::Start(self.position)).is_err()
            || Read::by_ref(&mut self.file)
                .take(64 * 1024)
                .read_to_end(&mut data)
                .is_err()
        {
            return Vec::new();
        }
        self.position += data.len() as u64;
        self.partial.push_str(&String::from_utf8_lossy(&data));
        let mut out = Vec::new();
        while let Some(i) = self.partial.find('\n') {
            out.push(
                self.partial
                    .drain(..=i)
                    .collect::<String>()
                    .trim_end()
                    .to_string(),
            );
        }
        if self.partial.len() > 4096 {
            self.partial.clear();
        }
        out
    }
}

/// `natlabb siem-kalla KATALOG NOD SERVER udp|tcp PAKET DHCP`
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let a = super::SourceArgs::parse(args).context("fel argument till siem-kalla")?;
    daemon::create_dir(&a.dir)?;
    let server = SocketAddr::new(a.server, crate::syslog::PORT);
    let mut sender = Sender::new(server, a.tcp, &a.node)?;
    let nflog = a.packets.then(nflog_socket).transpose()?;
    let mut dhcp = a.dhcp.then(|| {
        let path = crate::dhcp::server_paths(&a.node).2;
        File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .ok()
            .map(|file| Tail {
                file,
                position: 0,
                partial: String::new(),
            })
    });
    daemon::background(&a.dir)?;
    let mut buffer = vec![0u8; 8192];
    loop {
        let fds: Vec<i32> = nflog.iter().map(AsRawFd::as_raw_fd).collect();
        daemon::wait(&fds, 500);
        if let Some(s) = &nflog {
            for _ in 0..500 {
                let n = match receive(s.as_raw_fd(), &mut buffer) {
                    Ok(n) => n,
                    // Paket som inte hann läsas är borta.
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => continue,
                    Err(_) => break,
                };
                for l in nflog_parse(&buffer[..n]) {
                    if let Some(msg) = packet_message(&l) {
                        sender.send("natlabb-nf", &msg);
                    }
                }
            }
        }
        if let Some(Some(tail)) = &mut dhcp {
            for line in tail.lines() {
                if line.contains("DHCPACK(") {
                    sender.send("natlabb-dhcp", &line);
                }
            }
        }
    }
}

/// `natlabb siem-switch KATALOG NAMNRYMD SWITCH PORT...`
pub fn switch_main(args: &[String]) -> anyhow::Result<()> {
    let a = super::SwitchArgs::parse(args).context("fel argument till siem-switch")?;
    daemon::create_dir(&a.dir)?;
    let mut kmsg = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")
        .context("kärnloggen går inte att läsa")?;
    kmsg.seek(SeekFrom::End(0))?;
    daemon::enter(&a.ns)?;
    let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), crate::syslog::PORT);
    let mut sender = Sender::new(server, false, &a.switch)?;
    daemon::background(&a.dir)?;
    let mut last: HashMap<String, Instant> = HashMap::new();
    let mut record = [0u8; 8192];
    loop {
        daemon::wait(&[kmsg.as_raw_fd()], 500);
        for _ in 0..1000 {
            let n = match kmsg.read(&mut record) {
                Ok(n) if n > 0 => n,
                // EPIPE: äldre rader har skrivits över.
                Err(e) if e.raw_os_error() == Some(libc::EPIPE) => continue,
                _ => break,
            };
            let text = String::from_utf8_lossy(&record[..n]);
            let Some((port, mac)) = violation(&text, &a.ports) else {
                continue;
            };
            // Ett paket i sekunden kan bryta mot regeln länge: en rad per
            // port och adress var tionde sekund.
            let key = format!("{port} {mac}");
            if last
                .get(&key)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
            {
                continue;
            }
            if last.len() > 1000 {
                last.clear();
            }
            last.insert(key, Instant::now());
            sender.send(
                "natlabb-ps",
                &format!("switch={} port={port} mac={mac}", a.switch),
            );
        }
    }
}

/// Porten och adressen i en post ur `/dev/kmsg` (`prio,nr,tid,flaggor;text`).
pub fn violation(record: &str, ports: &[String]) -> Option<(String, String)> {
    let (_, text) = record.split_once(';')?;
    let text = text.lines().next()?;
    let port = text.strip_prefix("natlabb ps ")?.split_whitespace().next()?;
    if !ports.iter().any(|p| p == port) {
        return None;
    }
    let v = crate::portsecurity::Violation {
        time: String::new(),
        text: text.to_string(),
    };
    let mac = crate::portsecurity::logged_mac(&v).unwrap_or_default();
    Some((port.to_string(), mac))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nflog_tolkas() {
        let attr = |t: u16, v: &[u8]| {
            let mut a = ((4 + v.len()) as u16).to_ne_bytes().to_vec();
            a.extend(t.to_ne_bytes());
            a.extend_from_slice(v);
            a.resize(a.len().next_multiple_of(4), 0);
            a
        };
        let mut ip = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 1, 0, 2, 10, 2, 0, 2];
        ip.extend([0x9c, 0x40, 0, 23]);
        let mut body = vec![2, 0, 0, 71];
        body.extend(attr(NFULA_PREFIX, b"siem neka fw\0"));
        body.extend(attr(NFULA_PAYLOAD, &ip));
        let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend(NFULNL_MSG_PACKET.to_ne_bytes());
        m.extend([0; 10]);
        m.extend(&body);
        let got = nflog_parse(&m);
        assert_eq!(got.len(), 1);
        assert_eq!(
            packet_message(&got[0]).unwrap(),
            "verdict=neka rule=fw SRC=10.1.0.2 DST=10.2.0.2 PROTO=TCP SPT=40000 DPT=23 IN= OUT="
        );
        // Trasiga längder får inte ge panik.
        for n in 0..m.len() {
            nflog_parse(&m[..n]);
        }
        assert!(headers(&[0x45]).is_none() && headers(&[]).is_none());
    }

    #[test]
    fn portskyddets_rader_ur_karnloggen() {
        let ports = vec!["v-pc1".to_string()];
        let r = "4,1,2,-;natlabb ps v-pc1 IN=v-pc1 OUT=sw MACSRC=02:00:00:00:00:99 x\n SUBSYSTEM=y";
        assert_eq!(
            violation(r, &ports),
            Some(("v-pc1".into(), "02:00:00:00:00:99".into()))
        );
        assert!(violation(r, &["v-pc2".to_string()]).is_none());
        assert!(violation("4,1,2,-;annat", &ports).is_none());
    }
}
