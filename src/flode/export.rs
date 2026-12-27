//! `natlabb flode-export`: läser paketens huvuden på en enhets gränssnitt,
//! räknar ihop dem till flöden och skickar dem som NetFlow v9 eller IPFIX.
//!
//! Bara inkommande paket räknas (som `ip flow ingress`), så att ett paket som
//! routern skickar vidare räknas en gång även när alla gränssnitt mäts. Inget
//! innehåll läses utöver IP- och transporthuvudet, och inget i nätet ändras.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use super::daemon::{self, now_ms};
use super::proto::{EXPORT_PER_DATAGRAM, Export, Tuple, encode, ip_packet};
use super::{ExportArgs, NETFLOW_PORT, SFLOW_PORT};

/// Flöden i minnet innan de äldsta skickas i förtid.
const CACHE_MAX: usize = 4096;
/// Byte som läses av varje paket.
const SNAP: usize = 128;
const PACKET_IGNORE_OUTGOING: i32 = 23;

/// Det exportören skriver om sig själv i `status.json`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Status {
    /// När filen skrevs (Unix, ms).
    pub time_ms: u64,
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub missing: Vec<String>,
    /// Räknade paket och tappade i kärnans kö.
    pub packets: u64,
    pub drops: u64,
    pub active_flows: u64,
    /// Skickade flödesposter och datagram.
    pub flows: u64,
    pub datagrams: u64,
    pub errors: u64,
    #[serde(default)]
    pub last_error: String,
    /// Senast ett datagram skickades (Unix, ms), 0 = aldrig.
    pub sent_ms: u64,
}

#[derive(Clone, Copy)]
struct Entry {
    bytes: u64,
    packets: u64,
    first_ms: u64,
    last_ms: u64,
}

/// Flödena som pågår.
struct Cache {
    map: HashMap<Tuple, Entry>,
    active_ms: u64,
    inactive_ms: u64,
}

impl Cache {
    fn add(&mut self, tuple: Tuple, bytes: u64, now: u64) {
        let e = self.map.entry(tuple).or_insert(Entry {
            bytes: 0,
            packets: 0,
            first_ms: now,
            last_ms: now,
        });
        e.bytes += bytes;
        e.packets += 1;
        e.last_ms = now;
    }

    /// Flöden som ska skickas nu.
    fn expired(&mut self, now: u64) -> Vec<Export> {
        let full = self.map.len() >= CACHE_MAX;
        let mut out = Vec::new();
        self.map.retain(|t, e| {
            let done = full
                || now.saturating_sub(e.last_ms) >= self.inactive_ms
                || now.saturating_sub(e.first_ms) >= self.active_ms;
            if done {
                out.push(Export {
                    tuple: *t,
                    bytes: e.bytes,
                    packets: e.packets,
                    first_ms: e.first_ms,
                    last_ms: e.last_ms,
                });
            }
            !done
        });
        out
    }
}

/// Ett rått uttag som får alla inkommande paket på `iface`, utan länkhuvudet.
fn capture(iface: &str) -> anyhow::Result<OwnedFd> {
    let name = std::ffi::CString::new(iface)?;
    // SAFETY: strängen lever under anropet.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        bail!("gränssnittet {iface} finns inte");
    }
    // SAFETY: protokoll 0, så inget tas emot före bindningen.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        bail!(
            "kunde inte öppna ett paketuttag: {}",
            std::io::Error::last_os_error()
        );
    }
    // SAFETY: `fd` är nyss öppnad och ägs bara här.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    daemon::socket_option(fd.as_raw_fd(), libc::SOL_PACKET, PACKET_IGNORE_OUTGOING, 1);
    daemon::socket_option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 4 << 20);
    // SAFETY: en nollställd adress är giltig, och längden stämmer.
    let ok = unsafe {
        let mut a: libc::sockaddr_ll = std::mem::zeroed();
        a.sll_family = libc::AF_PACKET as u16;
        a.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        a.sll_ifindex = index as i32;
        libc::bind(
            fd.as_raw_fd(),
            (&raw const a).cast(),
            std::mem::size_of_val(&a) as libc::socklen_t,
        ) == 0
    };
    if !ok {
        bail!(
            "kunde inte lyssna på {iface}: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(fd)
}

/// Nästa paket i kön: huvudet, paketets hela längd och protokollet. `None`
/// när kön är tom; utgående paket ger längden 0.
fn receive(fd: i32, buf: &mut [u8; SNAP]) -> Option<(usize, u16)> {
    // SAFETY: bufferten och adressen lever under anropet med rätt längder.
    unsafe {
        let mut from: libc::sockaddr_ll = std::mem::zeroed();
        let mut len = std::mem::size_of_val(&from) as libc::socklen_t;
        let n = libc::recvfrom(
            fd,
            buf.as_mut_ptr().cast(),
            SNAP,
            libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            (&raw mut from).cast(),
            &raw mut len,
        );
        if n < 0 {
            return None;
        }
        if from.sll_pkttype == libc::PACKET_OUTGOING {
            return Some((0, 0));
        }
        Some((n as usize, u16::from_be(from.sll_protocol)))
    }
}

/// Antalet paket kärnan har tappat sedan förra anropet.
fn dropped(fd: i32) -> u64 {
    // SAFETY: `s` lever under anropet och längden stämmer.
    unsafe {
        let mut s = [0u32; 2];
        let mut len = std::mem::size_of_val(&s) as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_STATISTICS,
            s.as_mut_ptr().cast(),
            &raw mut len,
        ) != 0
        {
            return 0;
        }
        u64::from(s[1])
    }
}

/// Paketets flöde och längd ur det kärnan gav.
fn packet(buf: &[u8], len: usize, protocol: u16) -> Option<(Tuple, u64)> {
    let mut b = &buf[..len.min(buf.len())];
    let mut protocol = protocol;
    // En VLAN-tagg som kärnan inte har lyft bort.
    if protocol == libc::ETH_P_8021Q as u16 {
        protocol = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]);
        b = b.get(4..)?;
    }
    if protocol != libc::ETH_P_IP as u16 && protocol != libc::ETH_P_IPV6 as u16 {
        return None;
    }
    let (tuple, total) = ip_packet(b)?;
    let total = if total == 0 || total > len as u64 {
        len as u64
    } else {
        total
    };
    Some((tuple, total))
}

/// Exporten till insamlaren själv, också andra enheters, räknas inte.
fn is_export(t: &Tuple, target: IpAddr) -> bool {
    t.proto == 17 && t.dst == target && (t.dport == NETFLOW_PORT || t.dport == SFLOW_PORT)
}

/// Uttaget exporten skickas från.
fn sender(a: &ExportArgs) -> anyhow::Result<(UdpSocket, SocketAddr)> {
    if let Some(ns) = &a.ns {
        // En switch har ingen adress: datagrammen lämnas direkt i insamlarens
        // namnrymd, från en loopbackadress som säger vilken switch det är.
        daemon::enter(ns)?;
        let [.., hi, lo] = a.id.to_be_bytes();
        let socket = UdpSocket::bind((Ipv4Addr::new(127, 1, hi, lo), 0))?;
        return Ok((socket, SocketAddr::from((Ipv4Addr::LOCALHOST, NETFLOW_PORT))));
    }
    let socket = UdpSocket::bind(if a.target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
    if let Some(vrf) = &a.vrf {
        // SAFETY: namnet lever under anropet och längden stämmer.
        let r = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                vrf.as_ptr().cast(),
                vrf.len() as libc::socklen_t,
            )
        };
        if r != 0 {
            bail!("VRF:en {vrf} finns inte: {}", std::io::Error::last_os_error());
        }
    }
    Ok((socket, SocketAddr::new(a.target, NETFLOW_PORT)))
}

/// Huvudprogrammet för `natlabb flode-export`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let a = ExportArgs::parse(args).context("ogiltiga argument")?;
    daemon::create_dir(&a.dir)?;
    let mut status = Status::default();
    let mut sockets = Vec::new();
    for i in &a.interfaces {
        match capture(i) {
            Ok(fd) => {
                sockets.push(fd);
                status.interfaces.push(i.clone());
            }
            Err(e) => {
                eprintln!("{e:#}");
                status.missing.push(i.clone());
            }
        }
    }
    if sockets.is_empty() {
        bail!("inget gränssnitt kunde mätas: {}", status.missing.join(", "));
    }
    let (udp, to) = sender(&a)?;
    let file = daemon::open(&a.dir, "status.json")?;
    daemon::background(&a.dir)?;
    run(&a, &sockets, &udp, to, &file, status)
}

fn run(
    a: &ExportArgs,
    sockets: &[OwnedFd],
    udp: &UdpSocket,
    to: SocketAddr,
    file: &std::fs::File,
    mut status: Status,
) -> ! {
    let start = Instant::now();
    let fds: Vec<i32> = sockets.iter().map(|s| s.as_raw_fd()).collect();
    let mut cache = Cache {
        map: HashMap::new(),
        active_ms: u64::from(a.active_secs) * 1000,
        inactive_ms: u64::from(a.inactive_secs) * 1000,
    };
    let mut connected = false;
    let mut sequence = 0u32;
    let mut buf = [0u8; SNAP];
    let (mut next_expiry, mut next_status) = (start, start);
    loop {
        daemon::wait(&fds, 250);
        let uptime = start.elapsed().as_millis() as u64;
        for &fd in &fds {
            // Tak per varv, så att tidsgränserna hinns med under en flod.
            for _ in 0..2000 {
                let Some((len, protocol)) = receive(fd, &mut buf) else {
                    break;
                };
                if len == 0 {
                    continue;
                }
                let Some((tuple, bytes)) = packet(&buf, len, protocol) else {
                    continue;
                };
                if is_export(&tuple, a.target) {
                    continue;
                }
                status.packets += 1;
                cache.add(tuple, bytes, uptime);
                if cache.map.len() >= CACHE_MAX {
                    break;
                }
            }
        }
        let now = Instant::now();
        if now >= next_expiry || cache.map.len() >= CACHE_MAX {
            next_expiry = now + Duration::from_millis(500);
            let flows = cache.expired(uptime);
            for chunk in flows.chunks(EXPORT_PER_DATAGRAM) {
                sequence = sequence.wrapping_add(1);
                let data = encode(a.version, a.id, sequence, uptime, now_ms(), chunk);
                connected = connected || udp.connect(to).is_ok();
                let sent = if connected {
                    udp.send(&data)
                } else {
                    udp.send_to(&data, to)
                };
                match sent {
                    Ok(_) => {
                        status.datagrams += 1;
                        status.flows += chunk.len() as u64;
                        status.sent_ms = now_ms();
                        status.last_error.clear();
                    }
                    Err(e) => {
                        status.errors += 1;
                        status.last_error = match e.kind() {
                            std::io::ErrorKind::ConnectionRefused => {
                                "insamlaren tar inte emot (porten är stängd)".into()
                            }
                            std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable => {
                                "ingen väg till insamlaren".into()
                            }
                            std::io::ErrorKind::PermissionDenied => "brandväggen stoppar exporten".into(),
                            _ => e.to_string(),
                        };
                        connected = false;
                    }
                }
            }
        }
        if now >= next_status {
            next_status = now + Duration::from_secs(1);
            status.drops += fds.iter().map(|&fd| dropped(fd)).sum::<u64>();
            status.active_flows = cache.map.len() as u64;
            status.time_ms = now_ms();
            daemon::rewrite(file, &serde_json::to_string(&status).unwrap_or_default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuple(dport: u16) -> Tuple {
        Tuple {
            src: "10.0.0.1".parse().unwrap(),
            dst: "10.0.0.2".parse().unwrap(),
            proto: 17,
            sport: 4000,
            dport,
            dscp: 0,
        }
    }

    #[test]
    fn floden_skickas_efter_aktiv_och_inaktiv_tid() {
        let mut c = Cache {
            map: HashMap::new(),
            active_ms: 10_000,
            inactive_ms: 5_000,
        };
        c.add(tuple(1), 100, 0);
        c.add(tuple(2), 100, 0);
        c.add(tuple(1), 100, 4_000);
        assert!(c.expired(4_500).is_empty());
        // Det tysta går efter fem sekunder, det pågående efter tio.
        let e = c.expired(6_000);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].tuple.dport, 2);
        c.add(tuple(1), 100, 8_000);
        let e = c.expired(10_000);
        assert_eq!((e[0].bytes, e[0].packets), (300, 3));
        assert!(c.map.is_empty());
    }

    #[test]
    fn exporten_raknas_inte_och_vlan_hoppas_over() {
        let target = "10.0.0.2".parse().unwrap();
        assert!(is_export(&tuple(2055), target));
        assert!(!is_export(&tuple(53), target));
        let mut b = vec![0, 10, 0x08, 0x00];
        b.extend([
            0x45, 0, 0, 84, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 8, 0, 0, 0,
        ]);
        let (t, n) = packet(&b, 88, 0x8100).unwrap();
        assert_eq!((t.proto, t.dport, n), (1, 0x0800, 84));
        assert!(packet(&b, 88, 0x0806).is_none());
    }
}
