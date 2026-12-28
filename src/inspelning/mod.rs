//! Uppspelning: spela in ett byggt labb och se hur det såg ut vid varje
//! tidpunkt.
//!
//! En inspelning ligger bredvid labbfilen, i `<labbfilen>.inspelning/`, en fil
//! per inspelning (katalogen 0700, filerna 0600, labbfilens ägare vid sudo).
//! Filen är en JSON-rad per post: först en rubrik med formatets version, sedan
//! ritningen (vid varje ändring), en full bild ibland, skillnader däremellan,
//! anteckningar (bygge, bokmärke) och till sist varför den slutade. En
//! avkortad eller trasig fil går att läsa fram till felet.
//!
//! Läget är en platt tabell med textnycklar ([`State`]), så en skillnad är
//! bara nya värden och borttagna nycklar. Hemligheter maskas innan något
//! skrivs, med samma lista som för AI-assistenten ([`crate::assistant::mask`]).

pub mod inspelare;
pub mod uppspelare;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::inspect::LiveState;
use crate::model::Topology;
use crate::snapshot::{IfaceState, NetState, NodeState, RouteState};

pub use inspelare::Recorder;
pub use uppspelare::{Cursor, Event, EventKind, Recording};

/// Filformatets namn och version.
pub const FORMAT: &str = "natlabb-inspelning";
pub const VERSION: u32 = 1;
/// Katalogens namn är labbfilens namn plus det här.
pub const DIR_SUFFIX: &str = ".inspelning";
/// Filändelsen.
pub const EXT: &str = "natrec";
/// Längsta inspelningen.
pub const MAX_MS: u64 = 2 * 60 * 60 * 1000;
/// Så stor får en inspelning bli.
pub const MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Längsta bokmärket (tecken).
pub const MAX_MARK: usize = 120;

/// Läget vid en tidpunkt. Nycklarna är fält åtskilda av tabbar:
///
/// - `dev NAMN`: `upp` eller `saknas`
/// - `if NAMN GRÄNSSNITT`: två siffror, administrativt uppe och bärare
/// - `mtu`, `ad` (adress), `rt` (rutt som JSON), `arp`, `svc`, `fw`, `upl`
/// - `nft NAMN NNNNN`: en rad i brandväggsreglerna
/// - `x NAMN FÄLT RAD`: övriga rader i [`NodeState`]
/// - `peer NAMN PROTOKOLL GRANNE`: `1 läge` om grannskapet är uppe, annars `0 läge`
/// - `rate NAMN GRÄNSSNITT`: mottaget och skickat i byte/s
pub type State = BTreeMap<String, String>;

pub(crate) fn key(parts: &[&str]) -> String {
    parts.join("\t")
}

/// Rubriken, filens första rad.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Header {
    pub format: String,
    pub version: u32,
    /// Sekunder sedan 1970.
    pub start: u64,
    /// Ritningens namn.
    #[serde(default)]
    pub lab: String,
}

/// En rad efter rubriken.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Line {
    /// Millisekunder sedan inspelningen började.
    pub t: u64,
    #[serde(flatten)]
    pub body: Body,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "lowercase")]
pub enum Body {
    /// Ritningen (utan hemligheter).
    Topo {
        topology: Box<Topology>,
    },
    Full {
        state: State,
    },
    Delta {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        set: State,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        del: Vec<String>,
    },
    /// Något som hände som inte syns i läget.
    Note {
        note: NoteKind,
        text: String,
    },
    /// Inspelningen slutade.
    Stop {
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoteKind {
    Build,
    Mark,
}

/// Skillnaden från `a` till `b`.
pub fn delta(a: &State, b: &State) -> (State, Vec<String>) {
    let set = b
        .iter()
        .filter(|(k, v)| a.get(*k) != Some(v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let del = a.keys().filter(|k| !b.contains_key(*k)).cloned().collect();
    (set, del)
}

pub fn apply(s: &mut State, set: &State, del: &[String]) {
    for k in del {
        s.remove(k);
    }
    for (k, v) in set {
        s.insert(k.clone(), v.clone());
    }
}

/// Nycklarna som börjar med `prefix`.
pub(crate) fn with_prefix<'a>(
    s: &'a State,
    prefix: &'a str,
) -> impl Iterator<Item = (&'a String, &'a String)> {
    s.range(prefix.to_string()..)
        .take_while(move |(k, _)| k.starts_with(prefix))
}

// ---------------------------------------------------------------- läget

/// Raderna i [`NodeState`] som sparas som de är.
macro_rules! line_sets {
    ($m:ident) => {
        $m!(
            evpn, rpki, nat64, sdwan, siem, multicast, mst, lldp, wifi, isis, mpls, bfd
        )
    };
}

/// Den fulla avläsningen som ett läge. `net` saknas när inget av labbet finns
/// i datorn; då räknas alla `names` som borta.
pub fn state_from(net: Option<&NetState>, live: &LiveState, names: &[String]) -> State {
    let mut s = State::new();
    for name in names {
        let present = net.is_some_and(|n| n.nodes.get(name).is_some_and(|x| !x.missing));
        s.insert(key(&["dev", name]), if present { "upp" } else { "saknas" }.into());
    }
    for (name, n) in net.iter().flat_map(|n| &n.nodes) {
        if n.missing {
            continue;
        }
        for (i, f) in &n.ifaces {
            s.insert(key(&["if", name, i]), flags(f.admin_up, f.carrier));
            s.insert(key(&["mtu", name, i]), f.mtu.to_string());
            for a in &f.addrs {
                s.insert(key(&["ad", name, i, a]), String::new());
            }
        }
        for r in &n.routes {
            if let Ok(j) = serde_json::to_string(r) {
                s.insert(key(&["rt", name, &j]), String::new());
            }
        }
        for (a, mac) in &n.neigh {
            s.insert(key(&["arp", name, a]), mac.clone());
        }
        for (svc, up) in &n.services {
            s.insert(key(&["svc", name, svc]), u8::from(*up).to_string());
        }
        if let Some(f) = n.forwarding {
            s.insert(key(&["fw", name, "4"]), u8::from(f).to_string());
        }
        if let Some(f) = n.forwarding6 {
            s.insert(key(&["fw", name, "6"]), u8::from(f).to_string());
        }
        for (nr, l) in n.nft.iter().enumerate() {
            s.insert(key(&["nft", name, &format!("{nr:05}")]), l.clone());
        }
        for (i, up) in &n.uplinks {
            s.insert(key(&["upl", name, i]), u8::from(*up).to_string());
        }
        macro_rules! sets {
            ($($f:ident),*) => {
                $(for l in &n.$f {
                    s.insert(key(&["x", name, stringify!($f), l]), String::new());
                })*
            };
        }
        line_sets!(sets);
    }
    peers(live, &mut s);
    s
}

pub(crate) fn flags(admin: bool, carrier: bool) -> String {
    format!("{}{}", u8::from(admin), u8::from(carrier))
}

/// Grannskapen från routingprotokollen. De finns inte i [`NetState`].
fn peers(live: &LiveState, s: &mut State) {
    let mut add = |node: &str, proto: &str, who: String, up: bool, state: &str| {
        s.insert(
            key(&["peer", node, proto, &who]),
            format!("{} {state}", u8::from(up)),
        );
    };
    for (n, v) in &live.ospf {
        for x in v {
            let up = x.state.starts_with("Full") || x.state.starts_with("2-Way");
            add(n, "OSPF", format!("{} på {}", x.router_id, x.iface), up, &x.state);
        }
    }
    for (n, v) in &live.bgp {
        for x in v {
            add(n, "BGP", x.address.clone(), x.state == "Established", &x.state);
        }
    }
    for (n, v) in &live.isis {
        for x in v {
            add(
                n,
                "IS-IS",
                format!("{} på {}", x.system, x.iface),
                x.state == "Up",
                &x.state,
            );
        }
    }
    for (n, v) in &live.bfd {
        for x in v {
            let state = if x.up { "uppe" } else { "nere" };
            add(n, "BFD", format!("{} på {}", x.peer, x.iface), x.up, state);
        }
    }
    for (n, v) in &live.rip {
        for x in v {
            add(n, "RIP", x.address.clone(), true, "");
        }
    }
}

/// Läget som [`NetState`], så att ögonblicksbildernas jämförelse går att
/// använda.
pub fn net_state(s: &State) -> NetState {
    let mut net = NetState::default();
    for (k, v) in s {
        let mut p = k.splitn(3, '\t');
        let (Some(kind), Some(name)) = (p.next(), p.next()) else {
            continue;
        };
        if kind == "rate" || kind == "peer" {
            continue;
        }
        let rest = p.next().unwrap_or("");
        let n: &mut NodeState = net.nodes.entry(name.to_string()).or_default();
        match kind {
            "dev" => n.missing = v == "saknas",
            "if" => {
                let f = iface(n, rest);
                f.admin_up = v.starts_with('1');
                f.carrier = v.ends_with('1');
            }
            "mtu" => iface(n, rest).mtu = v.parse().unwrap_or(0),
            "ad" => {
                if let Some((i, a)) = rest.split_once('\t') {
                    iface(n, i).addrs.insert(a.to_string());
                }
            }
            "rt" => {
                if let Ok(r) = serde_json::from_str::<RouteState>(rest) {
                    n.routes.insert(r);
                }
            }
            "arp" => {
                n.neigh.insert(rest.to_string(), v.clone());
            }
            "svc" => {
                n.services.insert(rest.to_string(), v == "1");
            }
            "fw" if rest == "4" => n.forwarding = Some(v == "1"),
            "fw" => n.forwarding6 = Some(v == "1"),
            "nft" => n.nft.push(v.clone()),
            "upl" => {
                n.uplinks.insert(rest.to_string(), v == "1");
            }
            "x" => {
                let Some((field, line)) = rest.split_once('\t') else {
                    continue;
                };
                macro_rules! sets {
                    ($($f:ident),*) => {
                        match field {
                            $(stringify!($f) => {
                                n.$f.insert(line.to_string());
                            })*
                            _ => {}
                        }
                    };
                }
                line_sets!(sets);
            }
            _ => {}
        }
    }
    net
}

fn iface<'a>(n: &'a mut NodeState, i: &str) -> &'a mut IfaceState {
    n.ifaces.entry(i.to_string()).or_default()
}

/// Rutterna hos en enhet.
pub fn routes(s: &State, node: &str) -> Vec<RouteState> {
    let prefix = format!("rt\t{node}\t");
    let mut v: Vec<RouteState> = with_prefix(s, &prefix)
        .filter_map(|(k, _)| serde_json::from_str(&k[prefix.len()..]).ok())
        .collect();
    v.sort();
    v
}

/// Grannskapen hos en enhet: (protokoll, granne, uppe, läge).
pub fn peers_of(s: &State, node: &str) -> Vec<(String, String, bool, String)> {
    let prefix = format!("peer\t{node}\t");
    with_prefix(s, &prefix)
        .filter_map(|(k, v)| {
            let (proto, who) = k[prefix.len()..].split_once('\t')?;
            let (up, state) = v.split_once(' ').unwrap_or((v, ""));
            Some((proto.into(), who.into(), up == "1", state.into()))
        })
        .collect()
}

/// ARP-posterna hos en enhet: (adress och gränssnitt, MAC).
pub fn arp_of(s: &State, node: &str) -> Vec<(String, String)> {
    let prefix = format!("arp\t{node}\t");
    with_prefix(s, &prefix)
        .map(|(k, v)| (k[prefix.len()..].to_string(), v.clone()))
        .collect()
}

/// Ett gränssnitts trafik i byte/s: (mottaget, skickat).
pub fn rate(s: &State, node: &str, iface: &str) -> (u64, u64) {
    s.get(&key(&["rate", node, iface]))
        .and_then(|v| {
            let (a, b) = v.split_once(' ')?;
            Some((a.parse().ok()?, b.parse().ok()?))
        })
        .unwrap_or((0, 0))
}

/// Är gränssnittet uppe? `None` om det inte finns med i läget.
pub fn iface_up(s: &State, node: &str, iface: &str) -> Option<bool> {
    s.get(&key(&["if", node, iface])).map(|v| v == "11")
}

/// Är enheten nere: borta ur datorn, eller alla dess gränssnitt nere?
pub fn device_down(s: &State, node: &str) -> bool {
    if s.get(&key(&["dev", node])).is_some_and(|v| v == "saknas") {
        return true;
    }
    let prefix = format!("if\t{node}\t");
    let mut any = false;
    // Taket gör att en elak fil inte kan göra frågan dyr.
    for (_, v) in with_prefix(s, &prefix).take(1000) {
        any = true;
        if v == "11" {
            return false;
        }
    }
    any
}

/// Enheterna i läget.
pub fn devices(s: &State) -> BTreeSet<String> {
    with_prefix(s, "dev\t").map(|(k, _)| k[4..].to_string()).collect()
}

// ---------------------------------------------------------------- lagring

/// Katalogen för labbfilens inspelningar.
pub fn dir_for(lab: &Path) -> PathBuf {
    let mut name = lab.file_name().unwrap_or_default().to_os_string();
    name.push(DIR_SUFFIX);
    lab.with_file_name(name)
}

/// Katalogen, om den finns och är en vanlig katalog (ingen symbolisk länk).
fn existing_dir(lab: &Path) -> Result<Option<PathBuf>> {
    let dir = dir_for(lab);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => Ok(Some(dir)),
        Ok(_) => bail!("{} är inte en katalog.", dir.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("kunde inte läsa {}", dir.display())),
    }
}

/// Ett inspelningsnamn får bara peka ut en fil i katalogen.
pub fn check_name(name: &str) -> Result<&str> {
    let n = name.trim();
    let n = n.strip_suffix(&format!(".{EXT}")).unwrap_or(n);
    if n.is_empty() || n.len() > 80 || !n.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
        bail!("Ogiltigt namn på inspelningen.");
    }
    Ok(n)
}

/// Sökvägen till en inspelning med namnet `name`.
pub fn path_of(lab: &Path, name: &str) -> Result<PathBuf> {
    let name = check_name(name)?;
    let Some(dir) = existing_dir(lab)? else {
        bail!("Det finns inga inspelningar.");
    };
    let p = dir.join(format!("{name}.{EXT}"));
    if !std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
        bail!("Det finns ingen inspelning som heter \"{name}\".");
    }
    Ok(p)
}

/// En rad i listan.
#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub path: PathBuf,
    /// Sekunder sedan 1970.
    pub start: u64,
    /// Längden i sekunder.
    pub seconds: u64,
    pub bytes: u64,
}

/// Inspelningarna bredvid labbfilen, äldst först, och filer som inte gick att
/// läsa. Bara början och slutet av varje fil läses.
pub fn list(lab: &Path) -> Result<(Vec<Entry>, Vec<String>)> {
    let (mut found, mut bad) = (Vec::new(), Vec::new());
    let Some(dir) = existing_dir(lab)? else {
        return Ok((found, bad));
    };
    for e in std::fs::read_dir(&dir)?.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != EXT) {
            continue;
        }
        let Some(name) = p.file_stem().and_then(|s| s.to_str()).map(String::from) else {
            continue;
        };
        match uppspelare::peek(&p) {
            Ok((header, ms, bytes)) => found.push(Entry {
                name,
                path: p,
                start: header.start,
                seconds: ms / 1000,
                bytes,
            }),
            Err(err) => bad.push(format!("{}: {err}", p.display())),
        }
    }
    found.sort_by(|a, b| (a.start, &a.name).cmp(&(b.start, &b.name)));
    Ok((found, bad))
}

pub fn delete(lab: &Path, name: &str) -> Result<()> {
    let p = path_of(lab, name)?;
    std::fs::remove_file(&p).with_context(|| format!("kunde inte ta bort {}", p.display()))
}

/// `3:05` eller `1:02:03`.
pub fn clock(ms: u64) -> String {
    let s = ms / 1000;
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}
