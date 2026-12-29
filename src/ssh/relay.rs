//! `natlabb ssh-rela KATALOG ENHET UID`: reläet i enhetens namnrymd.
//!
//! Öppnar port 22 som root, går i bakgrunden och lämnar sedan root för gott
//! (användaren `UID`, inga grupper, inga capabilities, `no_new_privs`, går inte
//! att spåra). Därefter kopierar det bara byte mellan TCP och serverns
//! unix-uttag. Före byten skickas en rad med klientens adress. Motparten på
//! uttaget måste vara `UID` eller root.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

/// Flest förbindelser på en gång, och från en och samma adress.
const MAX_CONNECTIONS: usize = 32;
const MAX_PER_ADDRESS: usize = 8;
/// Så länge får en förbindelse vara tyst.
const IDLE: Duration = Duration::from_secs(15 * 60);
/// Så länge får en skrivning vänta på en mottagare som inte läser.
const WRITE_WAIT: Duration = Duration::from_secs(60);

/// Ett uttag på port 22 för både IPv4 och IPv6 (IPv4 ensamt utan IPv6).
fn listen() -> anyhow::Result<TcpListener> {
    let six = || -> std::io::Result<TcpListener> {
        // SAFETY: anropen får giltiga argument; filbeskrivaren ägs av `OwnedFd` direkt.
        unsafe {
            let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(fd);
            let set = |level, name, value: libc::c_int| {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    level,
                    name,
                    (&raw const value).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            set(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0);
            set(libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
            let mut a: libc::sockaddr_in6 = std::mem::zeroed();
            a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            a.sin6_port = 22u16.to_be();
            a.sin6_addr.s6_addr = Ipv6Addr::UNSPECIFIED.octets();
            if libc::bind(
                fd.as_raw_fd(),
                (&raw const a).cast(),
                size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ) != 0
                || libc::listen(fd.as_raw_fd(), 32) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(TcpListener::from(fd))
        }
    };
    match six() {
        Ok(l) => Ok(l),
        Err(_) => TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 22))).context("port 22 är upptagen"),
    }
}

/// Lämnar root för gott.
fn confine(uid: u32) -> anyhow::Result<()> {
    // SAFETY: anropen rör inget minne utöver den tomma grupplistan.
    unsafe {
        if libc::geteuid() == 0 {
            let pw = libc::getpwuid(uid);
            let gid = if pw.is_null() { uid } else { (*pw).pw_gid };
            let gid = if gid == 0 { super::NOBODY } else { gid };
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(gid, gid, gid) != 0
                || libc::setresuid(uid, uid, uid) != 0
            {
                bail!("kunde inte lämna root: {}", std::io::Error::last_os_error());
            }
        }
        if libc::geteuid() == 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            // Användaren äger processen men ska inte kunna styra den in i namnrymden.
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
        {
            bail!("reläet kunde inte släppa sina rättigheter");
        }
    }
    Ok(())
}

/// Den andra ändens uid.
pub(super) fn peer_uid(s: &impl AsRawFd) -> Option<u32> {
    // SAFETY: strukturen och längden lever under anropet.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let ok = libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        ) == 0;
        ok.then_some(cred.uid)
    }
}

/// Kopierar åt båda hållen tills någon sida stänger eller allt är tyst.
fn copy(tcp: TcpStream, unix: UnixStream) -> std::io::Result<()> {
    tcp.set_write_timeout(Some(WRITE_WAIT))?;
    unix.set_write_timeout(Some(WRITE_WAIT))?;
    let mut fds = [tcp.as_raw_fd(), unix.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let mut buf = [0u8; 16 * 1024];
    let mut last = Instant::now();
    loop {
        // SAFETY: vektorn lever under anropet och längden stämmer.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(std::io::Error::last_os_error());
        }
        if n <= 0 {
            if last.elapsed() > IDLE {
                return Ok(());
            }
            continue;
        }
        for (i, fd) in fds.iter().enumerate() {
            if fd.revents == 0 {
                continue;
            }
            let got = if i == 0 {
                (&tcp).read(&mut buf)?
            } else {
                (&unix).read(&mut buf)?
            };
            if got == 0 {
                return Ok(());
            }
            if i == 0 {
                (&unix).write_all(&buf[..got])?;
            } else {
                (&tcp).write_all(&buf[..got])?;
            }
            last = Instant::now();
        }
    }
}

fn serve(listener: TcpListener, socket: String, uid: u32) -> ! {
    let open: Arc<Mutex<Vec<IpAddr>>> = Arc::default();
    loop {
        let Ok((tcp, from)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let from = from.ip().to_canonical();
        {
            let mut list = open.lock().unwrap_or_else(|e| e.into_inner());
            if list.len() >= MAX_CONNECTIONS || list.iter().filter(|a| **a == from).count() >= MAX_PER_ADDRESS
            {
                continue;
            }
            list.push(from);
        }
        let (open, socket) = (open.clone(), socket.clone());
        std::thread::spawn(move || {
            // Kör inte Nätlabb stängs förbindelsen direkt.
            if let Ok(mut unix) = UnixStream::connect(&socket)
                && peer_uid(&unix).is_some_and(|p| p == uid || p == 0)
                && writeln!(unix, "{from}").is_ok()
            {
                let _ = copy(tcp, unix);
            }
            let mut list = open.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = list.iter().position(|a| *a == from) {
                list.swap_remove(i);
            }
        });
    }
}

/// `natlabb ssh-rela KATALOG ENHET UID`, redan inne i namnrymden.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let Some((dir, device, uid)) = super::relay_args(args) else {
        bail!("användning: ssh-rela KATALOG ENHET UID");
    };
    crate::flode::daemon::create_dir(dir)?;
    let listener = listen()?;
    let socket = super::socket_path(uid, device);
    let log = crate::flode::daemon::open(dir, "error.log")?;
    let pid_file = crate::flode::daemon::open(dir, "service.pid")?;
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    // SAFETY: processen har bara en tråd här, så barnet får fortsätta.
    match unsafe { libc::fork() } {
        -1 => bail!(
            "kunde inte starta i bakgrunden: {}",
            std::io::Error::last_os_error()
        ),
        0 => {}
        child => {
            crate::flode::daemon::rewrite(&pid_file, &format!("{child}\n"));
            return Ok(());
        }
    }
    drop(pid_file);
    // SAFETY: bara filbeskrivare och processens egna egenskaper ändras.
    unsafe {
        libc::setsid();
        libc::dup2(null.as_raw_fd(), 0);
        libc::dup2(null.as_raw_fd(), 1);
        libc::dup2(log.as_raw_fd(), 2);
    }
    confine(uid)?;
    serve(listener, socket, uid)
}
