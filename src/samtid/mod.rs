//! Flera personer i samma ritning samtidigt.
//!
//! Inga nätportar: värden lyssnar på ett Unix-uttag i sin körkatalog (0700/0600, motpartens
//! användare kontrolleras) och gästerna går genom sin egen `ssh` till `natlabb samtid-bro`, som
//! kopplar stdin och stdout till uttaget. Värden bestämmer ordningen; se `host`, `guest`, `ops`
//! och `rights`.

pub mod guest;
pub mod host;
pub mod ops;
pub mod reach;
pub mod rights;
#[cfg(test)]
mod tests;

use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Protokollets version. Båda ändarna måste ha samma.
pub const PROTO: u32 = 1;
/// Flest gäster samtidigt, och flest som väntar på att godkännas.
pub const MAX_GUESTS: usize = 8;
/// Längsta namn på en deltagare.
pub const MAX_NAME: usize = 32;
/// Största meddelande från en gäst.
pub const MAX_FROM_GUEST: usize = 256 * 1024;
/// Största meddelande till en gäst (hela ritningen).
pub const MAX_TO_GUEST: usize = 4 * 1024 * 1024;
/// Så många id lånar värden ut åt gången.
pub const ID_BLOCK: u32 = 1000;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Host,
    Edit,
    View,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Host => "Värd",
            Role::Edit => "Får rita",
            Role::View => "Bara titta",
        }
    }
}

/// Vad en deltagare har markerat.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sel {
    Node(u32),
    Link(u32),
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Person {
    pub id: u32,
    pub name: String,
    pub role: Role,
    #[serde(default)]
    pub selected: Option<Sel>,
    #[serde(default)]
    pub cursor: Option<[f32; 2]>,
}

/// Färgen för en deltagare (samma hos alla).
pub fn color(id: u32) -> [u8; 3] {
    const COLORS: [[u8; 3]; 9] = [
        [230, 130, 40],
        [60, 150, 230],
        [200, 80, 190],
        [50, 170, 90],
        [225, 70, 70],
        [130, 110, 220],
        [0, 170, 170],
        [190, 160, 30],
        [140, 100, 70],
    ];
    COLORS[id as usize % COLORS.len()]
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        proto: u32,
        name: String,
        /// Slumpad nyckel som känner igen gästen vid återanslutning.
        token: String,
    },
    Ops {
        seq: u64,
        /// Senaste löpnumret gästen sett.
        base: u64,
        ops: Vec<ops::Op>,
    },
    Presence {
        cursor: Option<[f32; 2]>,
        selected: Option<Sel>,
    },
    NeedIds,
    SuggestBuild,
    Ping,
    Leave,
    /// Deltagarna, för `natlabb samtid lista` (bara från den egna datorn).
    List,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerMsg {
    /// Något gick fel och anslutningen stängs.
    Error {
        message: String,
    },
    /// Värden har inte godkänt än.
    Waiting,
    Welcome {
        you: u32,
        rev: u64,
        role: Role,
        doc: Value,
        ids: (u32, u32),
        /// Gästens senaste ändring som värden redan tagit hand om.
        last_seq: u64,
        people: Vec<Person>,
    },
    Change {
        rev: u64,
        by: String,
        ops: Vec<ops::Op>,
        /// Gästens egen ändring som nu är behandlad.
        #[serde(default)]
        ack: Option<u64>,
    },
    People {
        people: Vec<Person>,
    },
    Presence {
        from: u32,
        cursor: Option<[f32; 2]>,
        selected: Option<Sel>,
    },
    Notice {
        text: String,
    },
    Role {
        role: Role,
    },
    Ids {
        start: u32,
        end: u32,
    },
    Kicked {
        reason: String,
    },
    Ping,
}

/// Raden som bron lägger först, så att värden kan visa varifrån gästen kommer.
#[derive(Serialize, Deserialize)]
struct BridgeLine {
    bridge: BridgeInfo,
}

#[derive(Serialize, Deserialize)]
struct BridgeInfo {
    ssh: String,
}

/// Ett namn som det visas: utan styrtecken och inte för långt.
pub fn clean_name(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    let s: String = s.trim().chars().take(MAX_NAME).collect();
    if s.trim().is_empty() {
        "Gäst".into()
    } else {
        s.trim().to_string()
    }
}

/// Uttaget: `$NATLABB_SAMTID_SOCKET`, annars bredvid styrsocketen.
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("NATLABB_SAMTID_SOCKET").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    crate::control::socket_path().with_file_name("samtid.sock")
}

/// Var bron letar. En ssh-inloggning kan sakna `XDG_RUNTIME_DIR` fast fönstret har den.
fn socket_candidates() -> Vec<PathBuf> {
    let mut v = vec![socket_path()];
    if std::env::var_os("NATLABB_SAMTID_SOCKET").is_none() {
        // SAFETY: getuid har inga förutsättningar.
        let uid = unsafe { libc::getuid() };
        v.push(PathBuf::from(format!("/run/user/{uid}/natlabb/samtid.sock")));
        v.push(PathBuf::from(format!("/tmp/natlabb-{uid}/samtid.sock")));
    }
    v
}

fn connect() -> Option<UnixStream> {
    // SAFETY: geteuid har inga förutsättningar.
    let uid = unsafe { libc::geteuid() };
    socket_candidates().iter().find_map(|p| connect_to(p, uid))
}

/// Ansluter bara till användaren `uid`:s uttag. I /tmp kan vem som helst skapa katalogen först, så
/// där ska den också ägas av `uid` och inte vara en länk.
fn connect_to(path: &Path, uid: u32) -> Option<UnixStream> {
    use std::os::unix::fs::MetadataExt;
    if let Some(dir) = path.parent().filter(|d| d.starts_with("/tmp")) {
        let md = std::fs::symlink_metadata(dir).ok()?;
        if !md.is_dir() || md.uid() != uid {
            return None;
        }
    }
    UnixStream::connect(path)
        .ok()
        .filter(|s| host::peer_uid(s) == Some(uid))
}

const NOT_SHARING: &str = "Ingen ritning delas här. Be värden välja Dela ritningen, och logga in som samma \
    användare som värden.";

/// `natlabb samtid-bro`: kopplar stdin och stdout till värdens uttag. Tar inga argument, så att
/// den går att låsa en ssh-nyckel till.
pub fn bridge() -> anyhow::Result<()> {
    let mut out = std::io::stdout();
    let Some(mut sock) = connect() else {
        let m = serde_json::to_string(&ServerMsg::Error {
            message: NOT_SHARING.into(),
        })?;
        writeln!(out, "{m}")?;
        return Ok(());
    };
    let ssh = std::env::var("SSH_CONNECTION").unwrap_or_default();
    let ssh: String = ssh.chars().filter(|c| !c.is_control()).take(100).collect();
    let line = serde_json::to_string(&BridgeLine {
        bridge: BridgeInfo { ssh },
    })?;
    writeln!(sock, "{line}")?;
    let mut to_host = sock.try_clone()?;
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut to_host);
        let _ = to_host.shutdown(std::net::Shutdown::Both);
    });
    let mut buf = [0u8; 16 * 1024];
    loop {
        match sock.read(&mut buf) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => {
                out.write_all(&buf[..n])?;
                out.flush()?;
            }
        }
    }
}

/// `natlabb samtid lista`: vilka som är med i den ritning som delas här.
pub fn list() -> anyhow::Result<Vec<Person>> {
    let mut sock = connect().ok_or_else(|| anyhow::anyhow!("Ingen ritning delas här."))?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    writeln!(sock, "{}", serde_json::to_string(&ClientMsg::List)?)?;
    let mut reader = std::io::BufReader::new(sock);
    let line =
        read_line(&mut reader, MAX_TO_GUEST)?.ok_or_else(|| anyhow::anyhow!("Värden svarade inte."))?;
    match serde_json::from_slice(&line)? {
        ServerMsg::People { people } => Ok(people),
        ServerMsg::Error { message } => anyhow::bail!(message),
        _ => anyhow::bail!("Oväntat svar från värden."),
    }
}

/// En rad utan radbrytningen, högst `max` byte. `None` = slut.
pub(crate) fn read_line(r: &mut impl BufRead, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = r.by_ref().take(max as u64 + 1).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    } else if buf.len() > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "meddelandet är för stort",
        ));
    }
    Ok(Some(buf))
}
