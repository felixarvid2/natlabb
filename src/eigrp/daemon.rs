//! `natlabb eigrp-vakt`: en per router, i routerns namnrymd.
//!
//! Tjänsten öppnar ett uttag för IP-protokoll 88 per gränssnitt som root,
//! byter sedan till användaren `nobody` och behåller bara CAP_NET_ADMIN (för
//! `ip`, som lägger in rutterna). Paketen från nätet läses alltså utan rätt
//! till root:s filer. Uttagen är vanliga rå uttag: kärnan bygger IP-huvudet
//! och avsändaren är alltid gränssnittets egen adress.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Seek, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, bail, ensure};

use super::proto::{MAX_PACKET, Prefix};
use super::router::{Installed, MULTICAST, Router, Send, Settings};
use super::{KERNEL_PROTO, METRIC_EXTERNAL, METRIC_INTERNAL};
use crate::i18n::{tr, trf};

const PROTOCOL: libc::c_int = 88;
const NOBODY: u32 = 65534;
const CAP_NET_ADMIN: u32 = 12;
const MAX_CONFIG: u64 = 256 * 1024;
const MAX_INTERFACES: usize = 256;
/// Så många paket läses högst per uttag och varv.
const BURST: usize = 128;
const TICK_MS: i32 = 100;
/// Så ofta läggs rutterna in på nytt, om något annat tagit bort dem.
const RESYNC: Duration = Duration::from_secs(5);
/// Efter så många rader töms loggen.
const MAX_LOG_LINES: u32 = 5000;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Huvudprogrammet för `natlabb eigrp-vakt ARGUMENT`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    match args {
        [a, dir] if a == "start" && super::dir_ok(dir) => start(dir),
        [a, dir] if a == "stop" && super::dir_ok(dir) => stop(dir),
        [a, dir] if a == "run" && super::dir_ok(dir) => run(dir),
        [a, dir] if a == "crash" && super::dir_ok(dir) => crash(dir),
        _ => bail!(
            "{}",
            trf(format!("{} tar start, stop eller crash", super::COMMAND))
        ),
    }
}

/// Väntar högst `secs` sekunder på `done`.
fn wait(secs: u32, mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..secs * 10 {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Startar tjänsten i bakgrunden och väntar tills uttagen är öppna.
fn start(dir: &str) -> anyhow::Result<()> {
    let pid_file = format!("{dir}/pid");
    let _ = std::fs::remove_file(&pid_file);
    let log = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(format!("{dir}/log"))
        .with_context(|| trf(format!("kunde inte öppna loggen i {dir}")))?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args([super::COMMAND, "run", dir])
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // SAFETY: `setsid` är säkert mellan fork och exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let ready = wait(30, || {
        std::fs::read_to_string(&pid_file).is_ok_and(|s| s.ends_with('\n'))
            || matches!(child.try_wait(), Ok(Some(_)))
    });
    if !ready || matches!(child.try_wait(), Ok(Some(_))) {
        bail!("{}", trf(format!("Nätlabb: EIGRP startade inte, se {dir}/log")));
    }
    Ok(())
}

/// Är `pid` vår tjänst för `dir`?
fn is_daemon(pid: i32, dir: &str) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| {
        let args: Vec<&[u8]> = c.split(|b| *b == 0).collect();
        args.windows(3)
            .any(|w| w[0] == super::COMMAND.as_bytes() && w[1] == b"run" && w[2] == dir.as_bytes())
    })
}

fn running(dir: &str) -> Option<i32> {
    std::fs::read_to_string(format!("{dir}/pid"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|p| *p > 1 && is_daemon(*p, dir))
}

fn stop(dir: &str) -> anyhow::Result<()> {
    if let Some(pid) = running(dir) {
        // SAFETY: bara en signal till en prövad process.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        if !wait(10, || !is_daemon(pid, dir)) {
            // SAFETY: som ovan.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    // Städa även efter en tjänst som dött: vi är i nodens namnrymd.
    flush_routes();
    let _ = std::fs::remove_file(format!("{dir}/pid"));
    let _ = std::fs::remove_file(format!("{dir}/state.json"));
    Ok(())
}

/// Feltest: döda tjänsten utan avsked. Rutterna ligger kvar tills den startas
/// om (då städas de först).
fn crash(dir: &str) -> anyhow::Result<()> {
    let pid = running(dir).with_context(|| tr("EIGRP-tjänsten kör inte").to_string())?;
    // SAFETY: bara en signal till en prövad process.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let _ = std::fs::remove_file(format!("{dir}/pid"));
    let _ = std::fs::remove_file(format!("{dir}/state.json"));
    Ok(())
}

// ---------------------------------------------------------------- uttagen

fn cvt(r: libc::c_int) -> std::io::Result<libc::c_int> {
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn option<T>(fd: i32, level: i32, name: i32, value: &T) -> std::io::Result<()> {
    // SAFETY: pekaren och längden beskriver samma värde.
    cvt(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (value as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    })
    .map(|_| ())
}

fn address(ip: Ipv4Addr) -> libc::sockaddr_in {
    // SAFETY: en nollad sockaddr_in är giltig.
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    a.sin_family = libc::AF_INET as libc::sa_family_t;
    a.sin_addr.s_addr = u32::from(ip).to_be();
    a
}

/// Ett rått uttag för protokoll 88 bundet till gränssnittet, med gruppen.
fn socket(iface: &str) -> anyhow::Result<OwnedFd> {
    let name = std::ffi::CString::new(iface)?;
    // SAFETY: namnet är en nollavslutad sträng.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(index != 0, "{}", tr("gränssnittet finns inte"));
    // SAFETY: nya uttaget ägs direkt av `OwnedFd`.
    let fd = unsafe {
        OwnedFd::from_raw_fd(cvt(libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            PROTOCOL,
        ))?)
    };
    let raw = fd.as_raw_fd();
    // SAFETY: pekaren och längden beskriver namnet.
    cvt(unsafe {
        libc::setsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface.as_ptr().cast(),
            iface.len() as libc::socklen_t,
        )
    })?;
    let mreq = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from(MULTICAST).to_be(),
        },
        imr_address: libc::in_addr { s_addr: 0 },
        imr_ifindex: index as libc::c_int,
    };
    let one: libc::c_int = 1;
    let zero: libc::c_int = 0;
    // Nätkontroll (CS6), som Cisco.
    let tos: libc::c_int = 0xc0;
    option(raw, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreq)?;
    option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq)?;
    option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &one)?;
    option(raw, libc::IPPROTO_IP, libc::IP_TTL, &one)?;
    option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &zero)?;
    option(raw, libc::IPPROTO_IP, libc::IP_TOS, &tos)?;
    Ok(fd)
}

/// Läser ett paket: (avsändare, mottagaradress, EIGRP-delen).
fn receive(fd: i32, buf: &mut [u8]) -> Option<(Ipv4Addr, Ipv4Addr, &[u8])> {
    // SAFETY: pekaren och längden beskriver bufferten.
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
    let b = buf.get(..usize::try_from(n).ok()?)?;
    // Råa uttag ger IP-huvudet först.
    let ihl = usize::from(b.first()? & 0x0f) * 4;
    if b[0] >> 4 != 4 || ihl < 20 || b.len() < ihl {
        return Some((Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, &[]));
    }
    let ip = |at: usize| Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]);
    Some((ip(12), ip(16), &b[ihl..]))
}

fn transmit(fd: i32, to: Ipv4Addr, bytes: &[u8]) {
    let a = address(to);
    // Fel här betyder ett nedkopplat kort: tiderna tar hand om det.
    // SAFETY: pekarna och längderna beskriver värdena ovan.
    unsafe {
        libc::sendto(
            fd,
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
            (&raw const a).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
    }
}

// ---------------------------------------------------------------- rättigheter

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Byter till `nobody` och behåller bara CAP_NET_ADMIN, även i `ip`.
fn drop_privileges() -> anyhow::Result<()> {
    let header = CapHeader {
        // _LINUX_CAPABILITY_VERSION_3
        version: 0x2008_0522,
        pid: 0,
    };
    let only = CapData {
        effective: 1 << CAP_NET_ADMIN,
        permitted: 1 << CAP_NET_ADMIN,
        inheritable: 1 << CAP_NET_ADMIN,
    };
    let none = CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    };
    let data = [only, none];
    // SAFETY: anropen får bara pekare till värdena ovan.
    unsafe {
        for cap in 0..64 {
            if cap != CAP_NET_ADMIN {
                libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
            }
        }
        if libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0
            || libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(NOBODY, NOBODY, NOBODY) != 0
            || libc::setresuid(NOBODY, NOBODY, NOBODY) != 0
            || libc::geteuid() == 0
            || libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) != 0
            || libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_RAISE,
                CAP_NET_ADMIN,
                0,
                0,
            ) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
        {
            bail!(
                "{}: {}",
                tr("kunde inte lämna root"),
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- gränssnitten

/// Gränssnittens läge: (går att använda, adresser med prefixlängd).
fn links() -> BTreeMap<String, (bool, Vec<(Ipv4Addr, u8)>)> {
    let mut out: BTreeMap<String, (bool, Vec<(Ipv4Addr, u8)>)> = BTreeMap::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: listan gås igenom och lämnas tillbaka här; pekarna prövas.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return out;
        }
        let mut p = list;
        while !p.is_null() {
            let a = &*p;
            p = a.ifa_next;
            let name = std::ffi::CStr::from_ptr(a.ifa_name)
                .to_string_lossy()
                .into_owned();
            let flags = libc::IFF_UP as u32 | libc::IFF_RUNNING as u32;
            let e = out.entry(name).or_default();
            e.0 |= a.ifa_flags & flags == flags;
            if a.ifa_addr.is_null()
                || a.ifa_netmask.is_null()
                || i32::from((*a.ifa_addr).sa_family) != libc::AF_INET
            {
                continue;
            }
            let v4 = |s: *mut libc::sockaddr| u32::from_be((*s.cast::<libc::sockaddr_in>()).sin_addr.s_addr);
            e.1.push((
                Ipv4Addr::from(v4(a.ifa_addr)),
                v4(a.ifa_netmask).count_ones() as u8,
            ));
        }
        libc::freeifaddrs(list);
    }
    out
}

/// De av `wanted` som finns i kärnans huvudtabell utan att vara våra.
fn present_statics(wanted: &[Prefix]) -> BTreeSet<Prefix> {
    let text = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let have: BTreeSet<Prefix> = text
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let hex = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
            let metric: u32 = f.get(6)?.parse().ok()?;
            if metric == METRIC_INTERNAL || metric == METRIC_EXTERNAL {
                return None;
            }
            let dest = Ipv4Addr::from(hex(1)?.to_ne_bytes());
            let len = hex(7)?.count_ones() as u8;
            Some(Prefix::new(dest, len))
        })
        .collect();
    wanted.iter().filter(|p| have.contains(p)).copied().collect()
}

// ---------------------------------------------------------------- rutterna

fn flush_routes() {
    let proto = KERNEL_PROTO.to_string();
    let _ = Command::new("ip")
        .args(["-4", "route", "flush", "proto", &proto])
        .stderr(Stdio::null())
        .status();
}

/// Kör `ip -force -batch -` med raderna.
fn ip_batch(lines: &str) {
    if lines.is_empty() {
        return;
    }
    let child = Command::new("ip")
        .args(["-force", "-batch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        eprintln!("ip: {}", tr("misslyckades"));
        return;
    };
    if let Some(mut input) = child.stdin.take() {
        let _ = input.write_all(lines.as_bytes());
    }
    let _ = child.wait();
}

fn metric(r: &Installed) -> u32 {
    if r.external {
        METRIC_EXTERNAL
    } else {
        METRIC_INTERNAL
    }
}

/// Raderna som tar kärnan från `old` till `new`. Med `all` läggs alla in igen.
fn route_lines(
    old: &BTreeMap<Prefix, Installed>,
    new: &BTreeMap<Prefix, Installed>,
    names: &[String],
    all: bool,
) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (p, r) in old {
        if new.get(p).is_none_or(|n| metric(n) != metric(r)) {
            let _ = writeln!(
                out,
                "route del {p} proto {KERNEL_PROTO} metric {}",
                metric(r)
            );
        }
    }
    for (p, r) in new {
        let same = old
            .get(p)
            .is_some_and(|o| o.hops == r.hops && metric(o) == metric(r));
        if same && !all {
            continue;
        }
        let _ = write!(out, "route replace {p} proto {KERNEL_PROTO} metric {}", metric(r));
        for (via, i) in &r.hops {
            let _ = write!(out, " nexthop via {via} dev {}", names[*i]);
        }
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------- körningen

fn load(dir: &str) -> anyhow::Result<Settings> {
    let path = format!("{dir}/config.json");
    let meta = std::fs::metadata(&path).with_context(|| path.clone())?;
    ensure!(meta.len() <= MAX_CONFIG, "{}", tr("konfigurationen är för stor"));
    let s: Settings = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    ensure!(
        s.asn != 0
            && s.interfaces.len() <= MAX_INTERFACES
            && s.networks.len() <= super::MAX_NETWORKS
            && s.interfaces
                .iter()
                .all(|i| crate::frr::iface_name_ok(&i.name)),
        "{}",
        tr("konfigurationen går inte att använda")
    );
    Ok(s)
}

/// Loggen får inte växa utan tak.
fn log(lines: &mut u32, text: &str) {
    *lines += 1;
    if *lines > MAX_LOG_LINES {
        // SAFETY: tömmer bara den egna loggen, som är öppnad för tillägg.
        unsafe { libc::ftruncate(2, 0) };
        *lines = 1;
    }
    eprintln!("{text}");
}

fn run(dir: &str) -> anyhow::Result<()> {
    let settings = load(dir)?;
    let names: Vec<String> = settings.interfaces.iter().map(|i| i.name.clone()).collect();
    let mut sockets: Vec<Option<OwnedFd>> = Vec::new();
    for i in &settings.interfaces {
        sockets.push(if i.passive {
            None
        } else {
            match socket(&i.name) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("{}: {e:#}", i.name);
                    None
                }
            }
        });
    }
    // Öppnas medan vi är root; sedan skrivs bara i den öppna filen.
    let state_path = format!("{dir}/state.json");
    let _ = std::fs::remove_file(&state_path);
    let mut state = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&state_path)
        .with_context(|| state_path.clone())?;
    // SAFETY: signalhanteraren sätter bara en flagga.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
    std::fs::write(format!("{dir}/pid"), format!("{}\n", std::process::id()))?;
    drop_privileges()?;
    flush_routes();

    let seed = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32))
        .unwrap_or(0)
        ^ std::process::id();
    let statics = settings.statics.clone();
    let mut router = Router::new(settings, seed);
    router.set_statics(BTreeSet::new(), Instant::now());
    let mut polls: Vec<libc::pollfd> = sockets
        .iter()
        .flatten()
        .map(|s| libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let mut buf = [0u8; MAX_PACKET + 61];
    let mut kernel: BTreeMap<Prefix, Installed> = BTreeMap::new();
    let mut synced = Instant::now();
    let mut written = String::new();
    let mut wrote = Instant::now();
    let mut log_lines = 0;
    let send = |router: &mut Router| {
        for Send { iface, to, bytes } in router.take_output() {
            if let Some(Some(s)) = sockets.get(iface) {
                transmit(s.as_raw_fd(), to, &bytes);
            }
        }
    };
    log(&mut log_lines, &trf(format!("EIGRP {} startar", router.settings.asn)));
    while !STOP.load(Ordering::SeqCst) {
        // SAFETY: pekaren och antalet beskriver vektorn.
        unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, TICK_MS) };
        let now = Instant::now();
        let state_of = links();
        let mut changed = false;
        for (i, name) in names.iter().enumerate() {
            let (up, addrs) = state_of.get(name).cloned().unwrap_or_default();
            let before = router.address(i);
            router.set_iface(i, up, addrs, now);
            changed |= before != router.address(i);
        }
        if !statics.is_empty() {
            router.set_statics(present_statics(&statics), now);
        }
        for (i, fd) in sockets.iter().enumerate() {
            let Some(fd) = fd else { continue };
            for _ in 0..BURST {
                let Some((from, to, data)) = receive(fd.as_raw_fd(), &mut buf) else {
                    break;
                };
                let own = state_of
                    .get(&names[i])
                    .is_some_and(|s| s.1.iter().any(|a| a.0 == to));
                if to == MULTICAST || own {
                    router.receive(i, from, data, now);
                    send(&mut router);
                }
            }
        }
        router.tick(now);
        send(&mut router);
        for line in router.take_events() {
            log(&mut log_lines, &line);
        }

        // Kärnan tar bort rutter när ett gränssnitt går ner.
        let new: BTreeMap<Prefix, Installed> = router.routes().into_iter().map(|r| (r.prefix, r)).collect();
        let all = changed || now.duration_since(synced) >= RESYNC;
        ip_batch(&route_lines(&kernel, &new, &names, all));
        if all {
            synced = now;
        }
        kernel = new;

        if now.duration_since(wrote) >= Duration::from_millis(500) {
            let text = serde_json::to_string(&router.status(now))?;
            if text != written {
                state.set_len(0)?;
                state.rewind()?;
                state.write_all(text.as_bytes())?;
                written = text;
            }
            wrote = now;
        }
    }
    router.shutdown();
    send(&mut router);
    flush_routes();
    state.set_len(0)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruttraderna_byter_och_tar_bort() {
        let r = |p: &str, external, via: u8| Installed {
            prefix: Prefix::new(p.parse().unwrap(), 24),
            hops: vec![(Ipv4Addr::new(10, 0, 0, via), 0)],
            external,
            metric: 1,
        };
        let map = |list: Vec<Installed>| list.into_iter().map(|r| (r.prefix, r)).collect::<BTreeMap<_, _>>();
        let old = map(vec![r("10.1.0.0", false, 1), r("10.2.0.0", false, 1)]);
        let new = map(vec![r("10.1.0.0", true, 1)]);
        let names = vec!["eth0".to_string()];
        assert_eq!(
            route_lines(&old, &new, &names, false),
            "route del 10.1.0.0/24 proto 192 metric 19\n\
             route del 10.2.0.0/24 proto 192 metric 19\n\
             route replace 10.1.0.0/24 proto 192 metric 21 nexthop via 10.0.0.1 dev eth0\n"
        );
        assert_eq!(route_lines(&new, &new, &names, false), "");
        assert!(route_lines(&new, &new, &names, true).starts_with("route replace"));
    }
}
