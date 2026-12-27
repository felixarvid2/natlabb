//! `natlabb matvarden DIR`: enhetens mätvärden i Prometheus textformat på port
//! 9100. Körs i nodens namnrymd. Uttagen öppnas som root, sedan går processen i
//! bakgrunden och blir nobody (med gruppen `frrvty` för att få fråga routingen).
//!
//! Allt som läses hör till namnrymden: `/proc/net/`, gränssnittens flaggor och
//! nodens egna FRR-demoner. Inget om datorn (processor, minne, diskar) lämnas ut.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use super::{EXPORTER_PORT, ExporterConfig, ProbeConfig, ProbeKind};

/// En probs senaste läge.
#[derive(Clone, Copy, Debug, Default)]
struct ProbeState {
    up: bool,
    rtt: f64,
    sent: u64,
    lost: u64,
}

/// Skyddar etikettvärden i textformatet.
fn label(v: &str) -> String {
    v.chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| match c {
            '\\' => "\\\\".chars().collect::<Vec<_>>(),
            '"' => "\\\"".chars().collect(),
            c => vec![c],
        })
        .collect()
}

/// Kolumnerna i `/proc/net/dev` som visas: (mätvärdet, hjälptext, kolumn).
const COUNTERS: [(&str, &str, usize); 8] = [
    ("rx_bytes", "Mottagna byte", 0),
    ("rx_packets", "Mottagna paket", 1),
    ("rx_errors", "Mottagningsfel", 2),
    ("rx_drops", "Tappade mottagna paket", 3),
    ("tx_bytes", "Sända byte", 8),
    ("tx_packets", "Sända paket", 9),
    ("tx_errors", "Sändningsfel", 10),
    ("tx_drops", "Tappade sända paket", 11),
];

/// Tolkar `/proc/net/dev`: gränssnitt och räknarna.
pub fn parse_dev(text: &str) -> Vec<(String, Vec<u64>)> {
    text.lines()
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let v: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            (v.len() >= 16).then(|| (name.trim().to_string(), v))
        })
        .collect()
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Antalet rutter i huvudtabellen, IPv4 och IPv6 (utan de lokala och länklokala).
fn route_counts(v4: &str, v6: &str) -> (usize, usize) {
    let four = v4.lines().skip(1).filter(|l| !l.trim().is_empty()).count();
    let six = v6
        .lines()
        .filter(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // fe80::/10, ff00::/8 och lo räknas inte.
            f.len() >= 10 && !f[0].starts_with("fe80") && !f[0].starts_with("ff") && f[9] != "lo"
        })
        .count();
    (four, six)
}

/// TCP-tillstånden i `/proc/net/tcp` (kolumn `st`).
const TCP_STATES: [&str; 12] = [
    "",
    "established",
    "syn_sent",
    "syn_recv",
    "fin_wait1",
    "fin_wait2",
    "time_wait",
    "close",
    "close_wait",
    "last_ack",
    "listen",
    "closing",
];

/// (lokal port, tillstånd) för varje rad i `/proc/net/tcp` eller `udp`.
fn sockets(text: &str) -> impl Iterator<Item = (u16, usize)> + '_ {
    text.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let port = u16::from_str_radix(f.get(1)?.rsplit_once(':')?.1, 16).ok()?;
        let state = usize::from_str_radix(f.get(3)?, 16).ok()?;
        Some((port, state))
    })
}

/// Gränssnittens läge: uppe och med länk.
fn links_up() -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` fyller i en lista som frigörs med `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut p = head;
    while !p.is_null() {
        // SAFETY: `p` pekar på en post i listan och namnet är nollavslutat.
        let (name, flags) = unsafe {
            let a = &*p;
            p = a.ifa_next;
            (
                std::ffi::CStr::from_ptr(a.ifa_name)
                    .to_string_lossy()
                    .into_owned(),
                a.ifa_flags as libc::c_int,
            )
        };
        let up = flags & libc::IFF_UP != 0 && flags & libc::IFF_RUNNING != 0;
        out.insert(name, up);
    }
    // SAFETY: listan kom från `getifaddrs` och används inte mer.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// Frågar en FRR-demon direkt på dess vty-uttag, som vtysh gör. vtysh själv
/// kräver root (PAM och /etc/frr). Frågan och svaret slutar med nolltecken; de
/// sista fyra byten i svaret är tre nollor och en felkod. `None` om demonen
/// inte svarar.
fn vty(dir: &str, daemon: &str, what: &str) -> Option<String> {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(format!("{dir}/{daemon}.vty")).ok()?;
    let limit = Some(Duration::from_secs(2));
    s.set_read_timeout(limit).ok()?;
    s.set_write_timeout(limit).ok()?;
    s.write_all(format!("{what}\0").as_bytes()).ok()?;
    let end = Instant::now() + Duration::from_secs(2);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < 1 << 20 && Instant::now() < end {
        let n = s.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        out.extend_from_slice(&buf[..n]);
        if let Some(text) = vty_answer(&out) {
            return text;
        }
    }
    None
}

/// Svaret när det är helt: `Some(None)` om demonen nekade frågan.
fn vty_answer(out: &[u8]) -> Option<Option<String>> {
    let [body @ .., 0, 0, 0, status] = out else {
        return None;
    };
    Some((*status == 0).then(|| String::from_utf8_lossy(body).into_owned()))
}

/// Grannar som har setts, så att en borttappad granne syns som nere.
#[derive(Default)]
struct Seen {
    ospf: BTreeSet<String>,
    bgp: BTreeSet<String>,
}

fn neighbours(out: &mut String, seen: &mut BTreeSet<String>, name: &str, now: BTreeMap<String, bool>) {
    seen.extend(now.keys().cloned());
    if seen.is_empty() {
        return;
    }
    let _ = writeln!(out, "# TYPE {name} gauge");
    for n in seen.iter() {
        let up = now.get(n).copied().unwrap_or(false);
        let _ = writeln!(out, "{name}{{neighbour=\"{}\"}} {}", label(n), u8::from(up));
    }
}

fn metrics(c: &ExporterConfig, probes: &[ProbeState], seen: &mut Seen) -> String {
    let mut out = String::new();
    let up = links_up();
    let dev = parse_dev(&read("/proc/net/dev"));
    for (metric, help, col) in COUNTERS {
        let _ = writeln!(out, "# HELP natlabb_interface_{metric}_total {help}");
        let _ = writeln!(out, "# TYPE natlabb_interface_{metric}_total counter");
        for (name, v) in &dev {
            let _ = writeln!(
                out,
                "natlabb_interface_{metric}_total{{interface=\"{}\"}} {}",
                label(name),
                v[col]
            );
        }
    }
    let _ = writeln!(out, "# TYPE natlabb_interface_up gauge");
    let mut names: BTreeSet<&str> = dev.iter().map(|d| d.0.as_str()).collect();
    // Ett kabelanslutet gränssnitt som har försvunnit är nere.
    names.extend(c.cabled.iter().map(String::as_str));
    for name in names {
        let _ = writeln!(
            out,
            "natlabb_interface_up{{interface=\"{}\",cabled=\"{}\"}} {}",
            label(name),
            u8::from(c.cabled.iter().any(|i| i == name)),
            u8::from(up.get(name).copied().unwrap_or(false))
        );
    }
    let (v4, v6) = route_counts(&read("/proc/net/route"), &read("/proc/net/ipv6_route"));
    let _ = writeln!(out, "# TYPE natlabb_routes gauge");
    let _ = writeln!(out, "natlabb_routes{{family=\"ipv4\"}} {v4}");
    let _ = writeln!(out, "natlabb_routes{{family=\"ipv6\"}} {v6}");
    let arp = read("/proc/net/arp")
        .lines()
        .skip(1)
        .filter(|l| l.split_whitespace().nth(2) != Some("0x0"))
        .count();
    let _ = writeln!(out, "# TYPE natlabb_neighbours gauge\nnatlabb_neighbours {arp}");
    if let Ok(n) = read("/proc/sys/net/netfilter/nf_conntrack_count")
        .trim()
        .parse::<u64>()
    {
        let _ = writeln!(
            out,
            "# TYPE natlabb_conntrack_entries gauge\nnatlabb_conntrack_entries {n}"
        );
    }

    let tcp = read("/proc/net/tcp") + "\n" + &read("/proc/net/tcp6");
    let udp = read("/proc/net/udp") + "\n" + &read("/proc/net/udp6");
    let mut states = [0u64; TCP_STATES.len()];
    let mut listening = BTreeSet::new();
    for (port, state) in sockets(&tcp) {
        if let Some(s) = states.get_mut(state) {
            *s += 1;
        }
        if state == 10 {
            listening.insert(port);
        }
    }
    let _ = writeln!(out, "# TYPE natlabb_tcp_sockets gauge");
    for (i, name) in TCP_STATES.iter().enumerate().skip(1) {
        let _ = writeln!(out, "natlabb_tcp_sockets{{state=\"{name}\"}} {}", states[i]);
    }
    if !c.services.is_empty() {
        let bound: BTreeSet<u16> = sockets(&udp).map(|s| s.0).collect();
        let _ = writeln!(out, "# TYPE natlabb_service_up gauge");
        for s in &c.services {
            let up = if s.udp {
                bound.contains(&s.port)
            } else {
                listening.contains(&s.port)
            };
            let _ = writeln!(
                out,
                "natlabb_service_up{{service=\"{}\",port=\"{}\"}} {}",
                label(&s.name),
                s.port,
                u8::from(up)
            );
        }
    }

    if !c.frr.is_empty() {
        let ospf = vty(&c.frr, "ospfd", "show ip ospf neighbor json")
            .map(|j| {
                crate::frr::parse_neighbors(&j)
                    .into_iter()
                    .map(|n| {
                        let up = n.state.starts_with("Full") || n.state.starts_with("2-Way");
                        (n.router_id, up)
                    })
                    .collect()
            })
            .unwrap_or_default();
        neighbours(&mut out, &mut seen.ospf, "natlabb_ospf_neighbour_up", ospf);
        let bgp = vty(&c.frr, "bgpd", "show bgp summary json")
            .map(|j| {
                crate::frr::parse_bgp_summary(&j)
                    .into_iter()
                    .map(|p| (p.address, p.state == "Established"))
                    .collect()
            })
            .unwrap_or_default();
        neighbours(&mut out, &mut seen.bgp, "natlabb_bgp_neighbour_up", bgp);
    }

    if !c.probes.is_empty() {
        type Value = fn(&ProbeState) -> String;
        let all: [(&str, &str, Value); 4] = [
            ("natlabb_probe_up", "gauge", |s| u8::from(s.up).to_string()),
            ("natlabb_probe_rtt_seconds", "gauge", |s| format!("{:.6}", s.rtt)),
            ("natlabb_probe_sent_total", "counter", |s| s.sent.to_string()),
            ("natlabb_probe_lost_total", "counter", |s| s.lost.to_string()),
        ];
        for (name, kind, value) in all {
            let _ = writeln!(out, "# TYPE {name} {kind}");
            for (p, s) in c.probes.iter().zip(probes) {
                // Utan svar finns ingen tid att visa.
                if name == "natlabb_probe_rtt_seconds" && !s.up {
                    continue;
                }
                let _ = writeln!(
                    out,
                    "{name}{{probe=\"{}\",target=\"{}\"}} {}",
                    p.kind.name(),
                    label(&p.target),
                    value(s)
                );
            }
        }
    }
    out
}

/// Ett rått ICMP-uttag i namnrymden. Öppnas före bytet av användare.
fn icmp_socket() -> anyhow::Result<OwnedFd> {
    // SAFETY: anropet ger en ny filbeskrivare som vi äger.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if fd < 0 {
        bail!("kunde inte öppna ICMP: {}", std::io::Error::last_os_error());
    }
    // SAFETY: `fd` är giltig och ägs bara här.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Internetkontrollsumman.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Ett eko-anrop med identiteten och löpnumret.
fn echo(id: u16, seq: u16) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = 8;
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[8..].copy_from_slice(b"natlabb!");
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

/// Är `packet` (med IP-huvud) svaret från `from` på vårt anrop?
fn is_reply(packet: &[u8], from: Ipv4Addr, id: u16, seq: u16) -> bool {
    let header = packet.first().map_or(0, |b| usize::from(b & 0x0f) * 4);
    if header < 20 || packet.len() < header + 8 || packet[12..16] != from.octets() {
        return false;
    }
    let icmp = &packet[header..];
    icmp[0] == 0 && icmp[4..6] == id.to_be_bytes() && icmp[6..8] == seq.to_be_bytes()
}

/// Ett ping med en sekunds tidsgräns: tiden i sekunder.
fn ping(fd: &OwnedFd, to: Ipv4Addr, id: u16, seq: u16) -> Option<f64> {
    let packet = echo(id, seq);
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(to.octets()),
        },
        sin_zero: [0; 8],
    };
    let start = Instant::now();
    // SAFETY: paketet och adressen lever under anropet och längderna stämmer.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&raw const addr).cast(),
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    if sent < 0 {
        return None;
    }
    let mut buf = [0u8; 1500];
    loop {
        let left = Duration::from_secs(1).checked_sub(start.elapsed())?;
        crate::flode::daemon::wait(&[fd.as_raw_fd()], left.as_millis().max(1) as i32);
        // SAFETY: bufferten lever under anropet och längden stämmer.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n > 0 && is_reply(&buf[..n as usize], to, id, seq) {
            return Some(start.elapsed().as_secs_f64());
        }
    }
}

/// Hämtar `/` och godtar 2xx och 3xx: tiden i sekunder.
fn http(to: SocketAddrV4) -> Option<f64> {
    let start = Instant::now();
    let limit = Duration::from_secs(2);
    let mut s = TcpStream::connect_timeout(&SocketAddr::V4(to), limit).ok()?;
    s.set_read_timeout(Some(limit)).ok()?;
    s.set_write_timeout(Some(limit)).ok()?;
    write!(
        s,
        "GET / HTTP/1.0\r\nHost: {to}\r\nUser-Agent: natlabb-matvarden\r\n\r\n"
    )
    .ok()?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head).ok()?;
    let ok = head.starts_with(b"HTTP/1.") && matches!(head[9], b'2' | b'3');
    ok.then(|| start.elapsed().as_secs_f64())
}

fn probe_loop(p: ProbeConfig, fd: Option<OwnedFd>, id: u16, state: Arc<Mutex<Vec<ProbeState>>>, i: usize) {
    let mut seq = 0u16;
    loop {
        let start = Instant::now();
        seq = seq.wrapping_add(1);
        let rtt = match (p.kind, &fd) {
            (ProbeKind::Ping, Some(fd)) => ping(fd, p.addr, id, seq),
            (ProbeKind::Ping, None) => None,
            (ProbeKind::Http, _) => http(SocketAddrV4::new(p.addr, p.port)),
        };
        if let Ok(mut all) = state.lock() {
            let s = &mut all[i];
            s.sent += 1;
            s.up = rtt.is_some();
            match rtt {
                Some(t) => s.rtt = t,
                None => s.lost += 1,
            }
        }
        std::thread::sleep(Duration::from_secs(1).saturating_sub(start.elapsed()));
    }
}

/// Gruppens nummer, om den finns.
fn group(name: &std::ffi::CStr) -> Option<libc::gid_t> {
    // SAFETY: namnet är nollavslutat och svaret läses direkt, i en process med en tråd.
    unsafe {
        let g = libc::getgrnam(name.as_ptr());
        (!g.is_null()).then(|| (*g).gr_gid)
    }
}

fn answer(mut s: TcpStream, body: impl FnOnce() -> String) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let mut request = [0u8; 2048];
    let mut n = 0;
    while n < request.len() && !request[..n].windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut request[n..]) {
            Ok(0) | Err(_) => break,
            Ok(r) => n += r,
        }
    }
    let (status, text) = if request[..n].starts_with(b"GET /metrics ") {
        ("200 OK", body())
    } else {
        ("404 Not Found", String::new())
    };
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
}

/// `natlabb matvarden DIR`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let [dir] = args else {
        bail!("användning: matvarden KATALOG");
    };
    if !super::exporter_dir_ok(dir) {
        bail!("fel katalog");
    }
    let text = std::fs::read_to_string(format!("{dir}/config.json")).context("config.json saknas")?;
    let mut c: ExporterConfig = serde_json::from_str(&text).context("config.json går inte att läsa")?;
    if !c.frr.is_empty() && !crate::frr::dir_ok(&c.frr) {
        c.frr.clear();
    }
    c.probes.truncate(super::PROBES_MAX);
    let sockets = c
        .probes
        .iter()
        .map(|p| (p.kind == ProbeKind::Ping).then(icmp_socket).transpose())
        .collect::<anyhow::Result<Vec<_>>>()?;
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, EXPORTER_PORT))
        .with_context(|| format!("port {EXPORTER_PORT} går inte att öppna"))?;
    let groups: Vec<libc::gid_t> = group(c"frrvty")
        .filter(|_| !c.frr.is_empty())
        .into_iter()
        .collect();
    crate::flode::daemon::background_as(dir, &groups)?;

    let state = Arc::new(Mutex::new(vec![ProbeState::default(); c.probes.len()]));
    for (i, (p, fd)) in c.probes.iter().cloned().zip(sockets).enumerate() {
        let state = state.clone();
        let id = (std::process::id() as u16).wrapping_add(i as u16);
        std::thread::spawn(move || probe_loop(p, fd, id, state, i));
    }
    let mut seen = Seen::default();
    for s in listener.incoming() {
        let Ok(s) = s else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        answer(s, || {
            let probes = state.lock().map(|p| p.clone()).unwrap_or_default();
            metrics(&c, &probes, &mut seen)
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolkar_proc_och_bygger_eko() {
        assert_eq!(vty_answer(b"{}\0\0\0\0"), Some(Some("{}".to_string())));
        assert_eq!(vty_answer(b"fel\0\0\0\x01"), Some(None));
        assert_eq!(vty_answer(b"{"), None);
        let dev = "a\nb\n  eth0: 10 2 0 1 0 0 0 0 30 4 5 6 0 0 0 0\n";
        let d = parse_dev(dev);
        assert_eq!((d[0].0.as_str(), d[0].1[0], d[0].1[11]), ("eth0", 10, 6));
        let tcp = "h\n 0: 00000000:238C 00000000:0000 0A 0:0\n";
        assert_eq!(sockets(tcp).next(), Some((9100, 10)));
        let p = echo(7, 9);
        assert_eq!(checksum(&p), 0, "kontrollsumman stämmer");
        let mut reply = vec![0x45u8; 1];
        reply.resize(20, 0);
        reply[12..16].copy_from_slice(&[10, 0, 0, 1]);
        reply.extend_from_slice(&p);
        reply[20] = 0;
        assert!(is_reply(&reply, Ipv4Addr::new(10, 0, 0, 1), 7, 9));
        assert!(!is_reply(&reply, Ipv4Addr::new(10, 0, 0, 2), 7, 9));
        assert!(!is_reply(&reply, Ipv4Addr::new(10, 0, 0, 1), 7, 8));
        assert_eq!(label("a\"b\\c\n"), "a\\\"b\\\\c");
    }
}
