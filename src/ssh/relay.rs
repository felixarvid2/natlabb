//! `natlabb ssh-rela KATALOG ENHET UID [PORTAR]`: reläet i enhetens
//! namnrymd.
//!
//! Öppnar port 22 (och för NETCONF, RESTCONF och gNMI de portarna) som root, går i bakgrunden och lämnar sedan root för gott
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

/// Ett uttag på porten för både IPv4 och IPv6 (IPv4 ensamt utan IPv6).
fn listen(port: u16) -> anyhow::Result<TcpListener> {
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
            a.sin6_port = port.to_be();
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
        Err(_) => TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port)))
            .with_context(|| format!("port {port} är upptagen")),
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
pub(crate) fn peer_uid(s: &impl AsRawFd) -> Option<u32> {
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

/// Kopierar åt båda hållen tills någon sida stänger eller allt är tyst i `idle`.
fn copy(tcp: TcpStream, unix: UnixStream, idle: Duration) -> std::io::Result<()> {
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
            if last.elapsed() > idle {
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

fn serve(listener: TcpListener, socket: String, uid: u32, open: Arc<Mutex<Vec<IpAddr>>>) -> ! {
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
                let _ = copy(tcp, unix, IDLE);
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
    let Some((dir, device, uid, ports)) = super::relay_args(args) else {
        bail!("användning: ssh-rela KATALOG ENHET UID [PORTAR]");
    };
    crate::flode::daemon::create_dir(dir)?;
    let listeners = ports
        .iter()
        .map(|p| Ok((listen(*p)?, super::port_path(uid, device, *p))))
        .collect::<anyhow::Result<Vec<_>>>()?;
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
    // Gränsen för antalet förbindelser gäller alla portarna tillsammans.
    let open: Arc<Mutex<Vec<IpAddr>>> = Arc::default();
    let mut listeners = listeners.into_iter();
    let Some((first, socket)) = listeners.next() else {
        bail!("ingen port att lyssna på");
    };
    for (listener, socket) in listeners {
        let open = open.clone();
        std::thread::spawn(move || serve(listener, socket, uid, open));
    }
    serve(first, socket, uid, open)
}

// ------------------------------------------------- frågor till AAA-servrar

/// Så länge får en fråga till en AAA-server vara tyst.
const OUT_IDLE: Duration = Duration::from_secs(15);
const CONNECT_WAIT: Duration = Duration::from_secs(3);
const DATAGRAM_MAX: usize = 4096;

/// Ett mål reläet får ansluta till: `tcp:ADRESS:PORT` eller `udp:ADRESS:PORT`.
pub fn destination(s: &str) -> Option<(bool, std::net::SocketAddrV4)> {
    let (proto, rest) = s.split_once(':')?;
    let udp = match proto {
        "tcp" => false,
        "udp" => true,
        _ => return None,
    };
    let a: std::net::SocketAddrV4 = rest.parse().ok()?;
    (crate::aaa::address_ok(*a.ip()) && a.port() != 0).then_some((udp, a))
}

/// En rad utan buffring, så att inget av det som kommer efter tappas.
fn request_line(s: &mut UnixStream) -> Option<String> {
    let mut line = Vec::new();
    let mut byte = [0u8];
    while line.len() < 64 {
        s.read_exact(&mut byte).ok()?;
        if byte[0] == b'\n' {
            return String::from_utf8(line).ok();
        }
        line.push(byte[0]);
    }
    None
}

/// Datagram åt båda hållen, var och en med längden (två byte) före.
fn datagrams(udp: std::net::UdpSocket, mut unix: UnixStream) -> std::io::Result<()> {
    unix.set_read_timeout(Some(OUT_IDLE))?;
    let mut back = unix.try_clone()?;
    udp.set_read_timeout(Some(OUT_IDLE))?;
    let receive = udp.try_clone()?;
    let answers = std::thread::spawn(move || {
        let mut buf = [0u8; DATAGRAM_MAX];
        while let Ok(n) = receive.recv(&mut buf) {
            let sent = back
                .write_all(&(n as u16).to_be_bytes())
                .and_then(|()| back.write_all(&buf[..n]));
            if sent.is_err() {
                break;
            }
        }
    });
    loop {
        let mut len = [0u8; 2];
        if unix.read_exact(&mut len).is_err() {
            break;
        }
        let len = usize::from(u16::from_be_bytes(len));
        if len > DATAGRAM_MAX {
            break;
        }
        let mut data = vec![0; len];
        if unix.read_exact(&mut data).is_err() || udp.send(&data).is_err() {
            break;
        }
    }
    drop(answers);
    Ok(())
}

/// En förbindelse från servern: målet måste stå i `allowed`.
fn forward(mut unix: UnixStream, allowed: &[(bool, std::net::SocketAddrV4)]) -> Option<()> {
    unix.set_read_timeout(Some(CONNECT_WAIT)).ok()?;
    unix.set_write_timeout(Some(CONNECT_WAIT)).ok()?;
    let line = request_line(&mut unix)?;
    let (proto, addr) = line.split_once(' ')?;
    let wanted = destination(&format!("{proto}:{addr}"))?;
    if !allowed.contains(&wanted) {
        return None;
    }
    let (udp, addr) = wanted;
    if udp {
        let socket = std::net::UdpSocket::bind(("0.0.0.0", 0)).ok()?;
        socket.connect(addr).ok()?;
        unix.write_all(b"ok\n").ok()?;
        datagrams(socket, unix).ok()
    } else {
        let tcp = TcpStream::connect_timeout(&addr.into(), CONNECT_WAIT).ok()?;
        unix.write_all(b"ok\n").ok()?;
        copy(tcp, unix, OUT_IDLE).ok()
    }
}

/// Tar emot förbindelser på unix-uttaget för alltid. Bara `uid` och root.
pub fn serve_out(
    listener: std::os::unix::net::UnixListener,
    uid: u32,
    allowed: Vec<(bool, std::net::SocketAddrV4)>,
) -> ! {
    // SAFETY: geteuid har inga förutsättningar.
    let me = unsafe { libc::geteuid() };
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let allowed = Arc::new(allowed);
    loop {
        let Ok((unix, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if !peer_uid(&unix).is_some_and(|p| p == uid || p == me || p == 0)
            || open.load(std::sync::atomic::Ordering::SeqCst) >= MAX_CONNECTIONS
        {
            continue;
        }
        open.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (open, allowed) = (open.clone(), allowed.clone());
        std::thread::spawn(move || {
            forward(unix, &allowed);
            open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
}

/// `natlabb ssh-aaa KATALOG ENHET UID MÅL...`, redan inne i namnrymden. Allt
/// öppnas efter att root har lämnats.
pub fn aaa_main(args: &[String]) -> anyhow::Result<()> {
    let Some((dir, device, uid, allowed)) = super::aaa_relay_args(args) else {
        bail!("användning: ssh-aaa KATALOG ENHET UID MÅL...");
    };
    crate::flode::daemon::create_dir(dir)?;
    let log = crate::flode::daemon::open(dir, "error.log")?;
    let pid_file = crate::flode::daemon::open(dir, "service.pid")?;
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    confine(uid)?;
    super::server::socket_dir(uid).map_err(anyhow::Error::msg)?;
    let path = super::aaa_socket_path(uid, device);
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).with_context(|| path.clone())?;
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
    serve_out(listener, uid, allowed)
}
