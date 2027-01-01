//! Frågorna till TACACS+ och RADIUS, och metodlistorna. Förbindelsen går till
//! reläet `natlabb ssh-aaa` i enhetens namnrymd ([`Relay`]), så frågan går
//! över labbets nät från enhetens adress.
//!
//! Reserven i en metodlista (`local` efter en grupp) används bara när servern
//! **inte svarar** ([`Answer::Silent`]), aldrig när den nekar.

use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::tacacs::{self as tac, Header};
use super::{Aaa, Method, Server, radius};
use crate::model::SshUser;

/// Så länge väntar en fråga på svar.
pub const TIMEOUT: Duration = Duration::from_secs(4);

/// Vägen ut: reläets unix-uttag och dess uid.
#[derive(Clone, Debug, PartialEq)]
pub struct Relay {
    pub path: String,
    pub uid: u32,
}

impl Relay {
    /// En förbindelse till `addr:port` från enhetens namnrymd.
    fn open(&self, udp: bool, addr: Ipv4Addr, port: u16) -> io::Result<UnixStream> {
        let mut s = UnixStream::connect(&self.path)?;
        // SAFETY: geteuid har inga förutsättningar.
        let me = unsafe { libc::geteuid() };
        if !crate::ssh::relay::peer_uid(&s).is_some_and(|u| u == self.uid || u == me || u == 0) {
            return Err(io::Error::other("fel ägare på reläets uttag"));
        }
        s.set_read_timeout(Some(TIMEOUT))?;
        s.set_write_timeout(Some(TIMEOUT))?;
        let proto = if udp { "udp" } else { "tcp" };
        writeln!(s, "{proto} {addr}:{port}")?;
        let mut ok = [0u8; 3];
        s.read_exact(&mut ok)?;
        if &ok != b"ok\n" {
            return Err(io::Error::other("reläet nekade"));
        }
        Ok(s)
    }
}

/// Vad servern sa.
#[derive(Debug, PartialEq)]
pub enum Answer<T> {
    Pass(T),
    Fail,
    /// Inget svar som går att lita på.
    Silent,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    // Utan slump går frågan inte att lita på; nollor ger bara ett sämre nummer.
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut out));
    out
}

/// En fråga och ett svar med TACACS+.
fn exchange(relay: &Relay, server: &Server, version: u8, kind: u8, body: &[u8]) -> io::Result<Vec<u8>> {
    let bad = || io::Error::other("obegripligt svar");
    let ip = server.ip().ok_or_else(bad)?;
    let mut s = relay.open(false, ip, server.port_or(49))?;
    let session = u32::from_be_bytes(random());
    s.write_all(&tac::packet(version, kind, 1, session, &server.key, body))?;
    let mut head = [0u8; tac::HEADER];
    s.read_exact(&mut head)?;
    let h = Header::parse(&head).ok_or_else(bad)?;
    if h.session != session || h.seq != 2 || h.kind != kind {
        return Err(bad());
    }
    let mut body = vec![0; h.length as usize];
    s.read_exact(&mut body)?;
    tac::obfuscate(&mut body, &h, &server.key);
    Ok(body)
}

/// Lösenordet (PAP).
pub fn tacacs_login(relay: &Relay, server: &Server, user: &str, password: &str, remote: &str) -> Answer<()> {
    let start = tac::AuthenStart {
        action: tac::LOGIN,
        authen_type: tac::TYPE_PAP,
        user: user.into(),
        port: "ssh".into(),
        remote: remote.into(),
        data: password.as_bytes().to_vec(),
    };
    // Ett längre namn eller lösenord än protokollet bär kan inte stämma.
    if user.len() > 255 || password.len() > 255 {
        return Answer::Fail;
    }
    match exchange(relay, server, tac::VERSION_PAP, tac::AUTHEN, &start.encode(1))
        .ok()
        .and_then(|b| tac::parse_authen_reply(&b))
    {
        Some(tac::STATUS_PASS) => Answer::Pass(()),
        Some(tac::STATUS_FAIL) => Answer::Fail,
        _ => Answer::Silent,
    }
}

/// Behörighet: `command` tom = en shell-session. Ger argumenten.
pub fn tacacs_authorize(
    relay: &Relay,
    server: &Server,
    user: &str,
    remote: &str,
    privilege: u8,
    command: &str,
) -> Answer<Vec<String>> {
    let mut words = command.split_whitespace();
    let mut args = vec![
        "service=shell".to_string(),
        format!("cmd={}", words.next().unwrap_or_default()),
    ];
    args.extend(words.map(|w| format!("cmd-arg={w}")));
    if !command.is_empty() {
        args.push("cmd-arg=<cr>".into());
    }
    // Servern ska aldrig få bara en del av ett kommando att bedöma.
    if args.len() > 255 || args.iter().any(|a| a.len() > 255) {
        return Answer::Fail;
    }
    let request = tac::Request {
        user: user.into(),
        port: "ssh".into(),
        remote: remote.into(),
        args,
    };
    let body = request.authorization(privilege);
    if body.len() > tac::BODY_MAX {
        return Answer::Fail;
    }
    match exchange(relay, server, tac::VERSION, tac::AUTHOR, &body)
        .ok()
        .and_then(|b| tac::parse_author_reply(&b))
    {
        Some((tac::AUTHOR_PASS_ADD | tac::AUTHOR_PASS_REPL, args)) => Answer::Pass(args),
        Some((tac::AUTHOR_FAIL, _)) => Answer::Fail,
        _ => Answer::Silent,
    }
}

/// En bokföringspost. Ger om servern tog emot den.
pub fn tacacs_account(relay: &Relay, server: &Server, request: &tac::Request, flags: u8) -> bool {
    let body = request.accounting(flags, 15);
    exchange(relay, server, tac::VERSION, tac::ACCT, &body)
        .ok()
        .and_then(|b| tac::parse_acct_reply(&b))
        == Some(tac::ACCT_SUCCESS)
}

/// Inloggning med RADIUS. Ger nivån om svaret hade någon.
pub fn radius_login(
    relay: &Relay,
    server: &Server,
    user: &str,
    password: &str,
    device: &str,
    remote: &str,
) -> Answer<Option<u8>> {
    let Some(ip) = server.ip() else {
        return Answer::Silent;
    };
    if user.len() > 253 || password.len() > 128 {
        return Answer::Fail;
    }
    let ask = || -> io::Result<radius::Reply> {
        let mut s = relay.open(true, ip, server.port_or(1812))?;
        let [id]: [u8; 1] = random();
        let authenticator: [u8; 16] = random();
        let packet = radius::request(id, &authenticator, &server.key, user, password, device, remote);
        // Varje datagram går med längden före (se reläet).
        s.write_all(&(packet.len() as u16).to_be_bytes())?;
        s.write_all(&packet)?;
        let end = Instant::now() + TIMEOUT;
        while Instant::now() < end {
            let mut len = [0u8; 2];
            s.read_exact(&mut len)?;
            let mut data = vec![0; usize::from(u16::from_be_bytes(len)).min(radius::PACKET_MAX)];
            s.read_exact(&mut data)?;
            // Ett svar med fel signatur räknas inte: vänta på det riktiga.
            if let Some(r) = radius::reply(&data, id, &authenticator, &server.key) {
                return Ok(r);
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    };
    match ask() {
        Ok(r) if r.code == radius::ACCESS_ACCEPT => Answer::Pass(r.privilege),
        Ok(r) if [radius::ACCESS_REJECT, radius::ACCESS_CHALLENGE].contains(&r.code) => Answer::Fail,
        _ => Answer::Silent,
    }
}

/// Vem som har loggat in.
#[derive(Clone, Debug, PartialEq)]
pub enum Who {
    Local(SshUser),
    Remote {
        name: String,
        server: Server,
        radius: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Granted {
    pub who: Who,
    pub privilege: u8,
}

/// Det en inloggning frågar med.
pub struct Ask<'a> {
    pub aaa: &'a Aaa,
    pub users: &'a [SshUser],
    pub relay: &'a Relay,
    pub device: &'a str,
    pub remote: &'a str,
}

fn local_user(u: &SshUser) -> Granted {
    Granted {
        who: Who::Local(u.clone()),
        privilege: u.privilege,
    }
}

impl Ask<'_> {
    /// `aaa authorization exec`: nivån, eller nej.
    fn exec_authorization(
        &self,
        name: &str,
        mut granted: Granted,
        from_radius: Option<u8>,
    ) -> Option<Granted> {
        if !self.aaa.new_model || self.aaa.exec_authorization.is_empty() {
            return Some(granted);
        }
        for method in &self.aaa.exec_authorization {
            match self.aaa.method(method) {
                Some(Method::Local) => return Some(granted),
                // RADIUS-nivån kom med inloggningen.
                Some(Method::Servers(_, true)) => {
                    if matches!(granted.who, Who::Remote { radius: true, .. }) {
                        granted.privilege = from_radius.unwrap_or(1);
                        return Some(granted);
                    }
                }
                Some(Method::Servers(servers, false)) => {
                    for s in servers {
                        match tacacs_authorize(self.relay, s, name, self.remote, granted.privilege, "") {
                            Answer::Pass(args) => {
                                if let Some(level) = privilege_of(&args) {
                                    granted.privilege = level;
                                }
                                return Some(granted);
                            }
                            Answer::Fail => return None,
                            Answer::Silent => {}
                        }
                    }
                }
                None => {}
            }
        }
        None
    }

    /// Lösenordet, enligt `aaa authentication login`.
    pub fn password(&self, user: &str, password: &str) -> Option<Granted> {
        for method in self.aaa.login_methods() {
            match method {
                Method::Local => {
                    let found = crate::ssh::server::check_login(self.users, user, password)?;
                    return self.exec_authorization(user, local_user(found), None);
                }
                Method::Servers(servers, radius) => {
                    // Tomma namn och lösenord går aldrig till en server.
                    if !crate::ssh::user_name_ok(user) || password.is_empty() {
                        return None;
                    }
                    for s in servers {
                        let answer = if radius {
                            radius_login(self.relay, s, user, password, self.device, self.remote)
                        } else {
                            match tacacs_login(self.relay, s, user, password, self.remote) {
                                Answer::Pass(()) => Answer::Pass(None),
                                Answer::Fail => Answer::Fail,
                                Answer::Silent => Answer::Silent,
                            }
                        };
                        match answer {
                            Answer::Pass(level) => {
                                let granted = Granted {
                                    who: Who::Remote {
                                        name: user.into(),
                                        server: s.clone(),
                                        radius,
                                    },
                                    privilege: 1,
                                };
                                return self.exec_authorization(user, granted, level);
                            }
                            Answer::Fail => return None,
                            Answer::Silent => {}
                        }
                    }
                }
            }
        }
        None
    }

    /// En publik nyckel, redan bevisad med en signatur. Nycklarna finns bara
    /// hos lokala användare. Går inloggningen först till en server gäller
    /// nyckeln bara om TACACS+-servern godkänner namnet eller inte svarar.
    pub fn key(&self, found: &SshUser) -> Option<Granted> {
        for method in self.aaa.login_methods() {
            match method {
                Method::Local => {
                    return self.exec_authorization(&found.name, local_user(found), None);
                }
                Method::Servers(servers, radius) => {
                    for s in servers {
                        if radius {
                            // RADIUS kan inte fråga utan lösenord: svarar
                            // servern alls gäller inte nyckeln.
                            let guess: String = random::<16>().iter().map(|b| format!("{b:02x}")).collect();
                            let probe =
                                radius_login(self.relay, s, &found.name, &guess, self.device, self.remote);
                            if probe != Answer::Silent {
                                return None;
                            }
                            continue;
                        }
                        match tacacs_authorize(self.relay, s, &found.name, self.remote, found.privilege, "") {
                            Answer::Pass(args) => {
                                let mut granted = local_user(found);
                                if !self.aaa.exec_authorization.is_empty()
                                    && let Some(level) = privilege_of(&args)
                                {
                                    granted.privilege = level;
                                }
                                return Some(granted);
                            }
                            Answer::Fail => return None,
                            Answer::Silent => {}
                        }
                    }
                }
            }
        }
        None
    }

    /// `aaa authorization commands`: får `user` köra `command`?
    pub fn command(&self, user: &str, privilege: u8, command: &str) -> bool {
        if !self.aaa.new_model || self.aaa.command_authorization.is_empty() {
            return true;
        }
        for method in &self.aaa.command_authorization {
            match self.aaa.method(method) {
                Some(Method::Local) => return true,
                Some(Method::Servers(servers, false)) => {
                    for s in servers {
                        match tacacs_authorize(self.relay, s, user, self.remote, privilege, command) {
                            Answer::Pass(_) => return true,
                            Answer::Fail => return false,
                            Answer::Silent => {}
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }
}

fn privilege_of(args: &[String]) -> Option<u8> {
    args.iter()
        .find_map(|a| {
            a.strip_prefix("priv-lvl=")
                .or_else(|| a.strip_prefix("priv-lvl*"))
        })
        .and_then(|v| v.parse().ok())
        .filter(|v| *v <= 15)
}
