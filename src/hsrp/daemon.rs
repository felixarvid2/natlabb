//! `natlabb hsrp-vakt`: en per router, i routerns namnrymd.
//!
//! Tjänsten öppnar uttagen som root, byter sedan till användaren `nobody` och
//! behåller bara CAP_NET_ADMIN (för `ip`, som sätter och tar den virtuella
//! adressen). Paketen från nätet läses alltså utan rätt till root:s filer. Bara
//! paket av rätt längd, från ett nät adressen hör till, med rätt version,
//! grupp, lösenord och adress används; allt annat kastas tyst.

use std::io::{Seek, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};

use super::proto::{self, Action, Machine, Opcode, Packet, Settings};
use super::{Config, GroupStatus, State};
use crate::i18n::{tr, trf};

const PORT: u16 = 1985;
const GROUP_V1: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
const GROUP_V2: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 102);
const NOBODY: u32 = 65534;
const CAP_NET_ADMIN: u32 = 12;
const MAX_CONFIG: u64 = 64 * 1024;
/// Så många paket läses högst per uttag och varv.
const BURST: usize = 64;
const TICK_MS: i32 = 100;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Huvudprogrammet för `natlabb hsrp-vakt ARGUMENT`.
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
        bail!("{}", trf(format!("Nätlabb: HSRP startade inte, se {dir}/log")));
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

fn stop(dir: &str) -> anyhow::Result<()> {
    let pid = std::fs::read_to_string(format!("{dir}/pid"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|p| *p > 1);
    if let Some(pid) = pid.filter(|p| is_daemon(*p, dir)) {
        // SAFETY: bara en signal till en prövad process.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        if !wait(10, || !is_daemon(pid, dir)) {
            // SAFETY: som ovan.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    let _ = std::fs::remove_file(format!("{dir}/pid"));
    let _ = std::fs::remove_file(format!("{dir}/state.json"));
    Ok(())
}

/// Feltest: döda tjänsten utan avsked. Adressen ligger kvar tills den startas om.
fn crash(dir: &str) -> anyhow::Result<()> {
    let pid = std::fs::read_to_string(format!("{dir}/pid"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|p| *p > 1 && is_daemon(*p, dir))
        .with_context(|| tr("HSRP-tjänsten kör inte").to_string())?;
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

/// Ett uttag på port 1985 bundet till gränssnittet, med båda grupperna.
fn socket(iface: &str) -> anyhow::Result<UdpSocket> {
    let name = std::ffi::CString::new(iface)?;
    // SAFETY: namnet är en nollavslutad sträng.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(index != 0, "{iface}: {}", tr("gränssnittet finns inte"));
    // SAFETY: nya uttaget ägs direkt av `OwnedFd`.
    let fd = unsafe {
        OwnedFd::from_raw_fd(cvt(libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        ))?)
    };
    let raw = fd.as_raw_fd();
    let one: libc::c_int = 1;
    let zero: libc::c_int = 0;
    option(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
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
    // SAFETY: strukturen är helt nollad före ifyllningen och längden stämmer.
    unsafe {
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = PORT.to_be();
        cvt(libc::bind(
            raw,
            (&raw const a).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ))
        .with_context(|| format!("{iface}: port {PORT}"))?;
    }
    let mreq = |group: Ipv4Addr| libc::ip_mreqn {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from(group).to_be(),
        },
        imr_address: libc::in_addr { s_addr: 0 },
        imr_ifindex: index as libc::c_int,
    };
    for g in [GROUP_V1, GROUP_V2] {
        option(raw, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreq(g))?;
    }
    option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq(GROUP_V1))?;
    option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &one)?;
    option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &zero)?;
    Ok(UdpSocket::from(fd))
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

/// Ett gränssnitts läge: går det att använda, och vilka adresser har det?
#[derive(Default)]
struct Link {
    up: bool,
    addrs: Vec<(Ipv4Addr, Ipv4Addr)>,
}

fn link(name: &str) -> Link {
    let mut out = Link::default();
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
            if std::ffi::CStr::from_ptr(a.ifa_name).to_bytes() != name.as_bytes() {
                continue;
            }
            let flags = libc::IFF_UP as u32 | libc::IFF_RUNNING as u32;
            out.up |= a.ifa_flags & flags == flags;
            if a.ifa_addr.is_null()
                || a.ifa_netmask.is_null()
                || i32::from((*a.ifa_addr).sa_family) != libc::AF_INET
            {
                continue;
            }
            let v4 = |s: *mut libc::sockaddr| {
                Ipv4Addr::from(u32::from_be((*s.cast::<libc::sockaddr_in>()).sin_addr.s_addr))
            };
            out.addrs.push((v4(a.ifa_addr), v4(a.ifa_netmask)));
        }
        libc::freeifaddrs(list);
    }
    out
}

// ---------------------------------------------------------------- körningen

struct Group {
    cfg: Config,
    machine: Machine,
    vip: Ipv4Addr,
    socket: usize,
    /// Egen adress på gränssnittet.
    own: Ipv4Addr,
}

fn run_ip(args: &[&str]) {
    match Command::new("ip").args(args).status() {
        Ok(s) if s.success() => {}
        _ => eprintln!("ip {}: {}", args.join(" "), tr("misslyckades")),
    }
}

impl Group {
    fn take(&self) {
        let vip = format!("{}/32", self.vip);
        let vif = &self.cfg.vif;
        // Av och på: kärnan annonserar adressen igen när kortet går upp.
        run_ip(&["link", "set", vif, "down"]);
        run_ip(&["addr", "replace", &vip, "dev", vif]);
        run_ip(&["link", "set", vif, "up"]);
    }

    fn release(&self) {
        let vif = &self.cfg.vif;
        run_ip(&["link", "set", vif, "down"]);
        run_ip(&["addr", "flush", "dev", vif]);
    }

    fn packet(&self, opcode: Opcode) -> Packet {
        let g = &self.cfg.group;
        Packet {
            v2: g.v2,
            opcode,
            state: self.machine.state,
            hello: g.hello_secs(),
            hold: g.hold_secs(),
            priority: self.machine.me.0,
            group: g.group,
            auth: g.auth().as_bytes().to_vec(),
            vip: self.vip,
        }
    }

    fn act(&self, actions: Vec<Action>, socket: &UdpSocket) {
        for a in actions {
            match a {
                Action::Send(op) => {
                    let to = if self.cfg.group.v2 { GROUP_V2 } else { GROUP_V1 };
                    let bytes = proto::encode(&self.packet(op), self.cfg.group.mac());
                    // Fel här betyder ett nedkopplat kort: tiderna tar hand om det.
                    let _ = socket.send_to(&bytes, SocketAddrV4::new(to, PORT));
                }
                Action::Take => self.take(),
                Action::Release => self.release(),
            }
        }
    }

    /// Prövar ett paket mot gruppen.
    fn accepts(&self, p: &Packet, from: Ipv4Addr, link: &Link) -> bool {
        let g = &self.cfg.group;
        p.v2 == g.v2
            && p.group == g.group
            && p.vip == self.vip
            && p.auth == g.auth().as_bytes()
            && link.addrs.iter().all(|(a, _)| *a != from)
            && link
                .addrs
                .iter()
                .any(|(a, mask)| u32::from(*a) & u32::from(*mask) == u32::from(from) & u32::from(*mask))
    }

    fn status(&self) -> GroupStatus {
        let g = &self.cfg.group;
        let name = |p: Option<proto::Peer>| match p {
            Some(p) if p.1 == self.own => "local".to_string(),
            Some(p) => p.1.to_string(),
            None => String::new(),
        };
        GroupStatus {
            iface: g.iface.clone(),
            group: g.group,
            version: if g.v2 { 2 } else { 1 },
            state: self.machine.state,
            priority: self.machine.me.0,
            preempt: g.preempt,
            vip: self.vip.to_string(),
            mac: super::mac_text(g.mac()),
            active: name(self.machine.active),
            standby: name(self.machine.standby),
        }
    }

    /// Följer gränssnittets och de bevakade gränssnittens läge.
    fn follow(&mut self, now: Instant) -> Vec<Action> {
        let g = &self.cfg.group;
        let parent = link(&g.iface);
        let lost: u32 = g
            .track
            .iter()
            .filter(|t| !link(&t.iface).up)
            .map(|t| u32::from(t.decrement))
            .sum();
        let priority = u32::from(g.priority).saturating_sub(lost) as u8;
        if let Some((own, _)) = parent.addrs.first() {
            self.own = *own;
        }
        self.machine.me = (priority, self.own);
        if parent.up && !parent.addrs.is_empty() {
            self.machine.up(now);
            Vec::new()
        } else if self.machine.state != State::Initial {
            self.machine.down()
        } else {
            Vec::new()
        }
    }
}

fn load(dir: &str) -> anyhow::Result<Vec<Config>> {
    let path = format!("{dir}/config.json");
    let meta = std::fs::metadata(&path).with_context(|| path.clone())?;
    ensure!(meta.len() <= MAX_CONFIG, "{}", tr("konfigurationen är för stor"));
    let list: Vec<Config> = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    ensure!(
        !list.is_empty() && list.len() <= super::MAX_GROUPS,
        "{}",
        tr("fel antal grupper")
    );
    for (i, c) in list.iter().enumerate() {
        ensure!(
            c.vif == format!("hsrp{i}") && super::check(&c.group).is_ok(),
            "{}",
            tr("en grupp i konfigurationen går inte att använda")
        );
    }
    Ok(list)
}

fn run(dir: &str) -> anyhow::Result<()> {
    let list = load(dir)?;
    let mut ifaces: Vec<String> = Vec::new();
    let mut sockets: Vec<UdpSocket> = Vec::new();
    let now = Instant::now();
    let mut groups = Vec::new();
    for cfg in list {
        let iface = cfg.group.iface.clone();
        let nr = match ifaces.iter().position(|i| *i == iface) {
            Some(nr) => nr,
            None => {
                sockets.push(socket(&iface)?);
                ifaces.push(iface);
                ifaces.len() - 1
            }
        };
        let g = &cfg.group;
        let settings = Settings {
            hello: Duration::from_secs(g.hello_secs().into()),
            hold: Duration::from_secs(g.hold_secs().into()),
            preempt: g.preempt,
            preempt_delay: Duration::from_secs(g.preempt_delay.into()),
        };
        let vip = super::parse_address(&g.address).context("adress")?.0;
        groups.push(Group {
            machine: Machine::new(settings, (g.priority, Ipv4Addr::UNSPECIFIED), now),
            vip,
            socket: nr,
            own: Ipv4Addr::UNSPECIFIED,
            cfg,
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
    for g in &groups {
        g.release();
    }

    let mut written = String::new();
    let mut polls: Vec<libc::pollfd> = sockets
        .iter()
        .map(|s| libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let mut buf = [0u8; proto::MAX_PACKET + 1];
    while !STOP.load(Ordering::SeqCst) {
        // SAFETY: pekaren och antalet beskriver vektorn.
        unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, TICK_MS) };
        let now = Instant::now();
        let before: Vec<State> = groups.iter().map(|g| g.machine.state).collect();
        for g in &mut groups {
            let actions = g.follow(now);
            g.act(actions, &sockets[g.socket]);
        }
        for (nr, socket) in sockets.iter().enumerate() {
            let here = link(&ifaces[nr]);
            for _ in 0..BURST {
                let Ok((len, from)) = socket.recv_from(&mut buf) else {
                    break;
                };
                let std::net::SocketAddr::V4(from) = from else {
                    continue;
                };
                let from = *from.ip();
                let Some(p) = proto::decode(&buf[..len]) else {
                    continue;
                };
                for g in groups.iter_mut().filter(|g| g.socket == nr) {
                    if g.accepts(&p, from, &here) {
                        let actions = g.machine.receive(p.opcode, p.state, (p.priority, from), now);
                        g.act(actions, socket);
                    }
                }
            }
        }
        for g in &mut groups {
            let actions = g.machine.tick(now);
            g.act(actions, &sockets[g.socket]);
        }
        for (g, old) in groups.iter().zip(before) {
            if g.machine.state != old {
                eprintln!(
                    "{} grupp {}: {} -> {}",
                    g.cfg.group.iface,
                    g.cfg.group.group,
                    old.label(),
                    g.machine.state.label()
                );
            }
        }
        let list: Vec<GroupStatus> = groups.iter().map(Group::status).collect();
        let text = serde_json::to_string(&list)?;
        if text != written {
            state.set_len(0)?;
            state.rewind()?;
            state.write_all(text.as_bytes())?;
            written = text;
        }
    }
    // Lämna över: säg till de andra och ta bort adresserna.
    for g in &mut groups {
        let actions = g.machine.down();
        g.act(actions, &sockets[g.socket]);
    }
    state.set_len(0)?;
    Ok(())
}
