//! `natlabb nac-vakt`: en per switch med nätåtkomst efter användare, som root i
//! datorns namnrymd. Den gör det skalvakten i `crate::dot1x` gör (öppnar
//! spärren för godkända adresser, i 30 sekunder i taget, och stänger när
//! `hostapd` eller den själv dör) och dessutom VLAN, MAC-inloggning, gäst-VLAN
//! och omstart av datorns DHCP-klient.
//!
//! Två uttag skapas i switchens managementnamnrymd (med `setns` i en egen
//! tråd): ett på 127.0.0.1 som `hostapd` frågar och ett mot RADIUS-servern.
//! Frågorna går vidare oförändrade. Ett svar får bara påverka något om dess
//! signatur stämmer med den delade hemligheten.
//!
//! Ordningen för en port: VLAN:et sätts innan spärren öppnas, och spärren
//! stängs innan VLAN:et återställs.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use super::packet::{self, Packet};
use super::{Args, Orig, PortSpec, SERVER_COMMENT};
use crate::dot1x::{self, LEASE_SECS};
use crate::i18n::{tr, trf};
use crate::{dhclient, dhcp};

/// Högsta antal adresser vakten följer på en port.
const MAX_STATIONS: usize = 8;
/// Högsta antal obesvarade frågor som minns.
const MAX_PENDING: usize = 256;
const TICK: Duration = Duration::from_millis(500);
/// Ett MAC-svar väntas så länge innan frågan skickas igen.
const MAB_TIMEOUT: Duration = Duration::from_secs(3);
const MAB_TRIES: u32 = 3;
/// Efter ett kabelavbrott frågas datorn först efter så här lång tid, och sedan
/// så här ofta så många gånger.
const RENEW_FIRST: Duration = Duration::from_secs(2);
const RENEW_AGAIN: Duration = Duration::from_secs(8);
const RENEW_TRIES: u32 = 6;

/// Efter en obesvarad MAC-fråga dröjer nästa försök så länge.
const MAB_AGAIN: Duration = Duration::from_secs(10);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Huvudprogrammet för `natlabb nac-vakt ARGUMENT`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    match args.split_first() {
        Some((a, rest)) if a == "start" => start(&Args::parse(rest).context("ogiltiga argument")?),
        Some((a, rest)) if a == "run" => run(Args::parse(rest).context("ogiltiga argument")?),
        _ => bail!("{}", trf(format!("{} tar start eller run", super::COMMAND))),
    }
}

/// Startar vakten i bakgrunden och väntar tills den är igång.
fn start(a: &Args) -> anyhow::Result<()> {
    let pid_file = format!("{}/watch.pid", a.dir);
    let _ = std::fs::remove_file(&pid_file);
    let log = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(format!("{}/error.log", a.dir))
        .with_context(|| trf(format!("kunde inte öppna loggen i {}", a.dir)))?;
    for i in 0..a.ports.len() {
        let socket = format!("{}/ctrl/eap{i}", a.dir);
        if !wait(|| std::path::Path::new(&socket).exists()) {
            bail!("{}", trf(format!("Nätlabb: hostapd startade inte för eap{i}")));
        }
    }
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg(super::COMMAND)
        .arg("run")
        .args(a.args())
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
    let ready = wait(|| {
        std::fs::read_to_string(&pid_file).is_ok_and(|s| !s.is_empty())
            || matches!(child.try_wait(), Ok(Some(_)))
    });
    if !ready || matches!(child.try_wait(), Ok(Some(_))) {
        bail!(
            "{}",
            trf(format!("Nätlabb: vakten startade inte, se {}/error.log", a.dir))
        );
    }
    Ok(())
}

fn wait(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Uttagen i managementnamnrymden.
struct Sockets {
    /// Det `hostapd` frågar.
    listen: UdpSocket,
    /// Ett mot servern för varje källa hos `hostapd`, så att dess nummer inte
    /// krockar.
    upstream: Vec<UdpSocket>,
    /// MAC-inloggningens egna.
    mab: UdpSocket,
}

fn sockets(id: u32, server: Ipv4Addr, upstream: usize) -> anyhow::Result<Sockets> {
    let ns = std::fs::File::open(format!("/run/netns/{}", dot1x::ns_name(id)))
        .context(tr("switchens managementnamnrymd saknas"))?;
    // `setns` flyttar bara tråden, som tar slut när uttagen är skapade.
    std::thread::spawn(move || -> anyhow::Result<Sockets> {
        // SAFETY: filbeskrivaren är öppen och pekar på en nätnamnrymd.
        if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            bail!("setns: {}", std::io::Error::last_os_error());
        }
        let connected = || -> anyhow::Result<UdpSocket> {
            let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
            s.connect((server, 1812))?;
            s.set_nonblocking(true)?;
            Ok(s)
        };
        let listen = UdpSocket::bind((Ipv4Addr::LOCALHOST, 1812))?;
        listen.set_nonblocking(true)?;
        Ok(Sockets {
            listen,
            upstream: (0..upstream)
                .map(|_| connected())
                .collect::<anyhow::Result<_>>()?,
            mab: connected()?,
        })
    })
    .join()
    .map_err(|_| anyhow::anyhow!(tr("tråden för uttagen kraschade")))?
}

/// Serverns svar för en station, sett av mellanhanden.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reply {
    Accept(Result<Option<u16>, &'static str>),
    Reject,
}

/// Läget för en MAC-inloggning.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Mab {
    Idle,
    Pending,
    Accepted(Result<Option<u16>, &'static str>),
    Rejected,
    /// Inget svar. Försöker igen efter tidpunkten.
    Silent(Instant),
}

#[derive(Clone, Debug)]
struct Station {
    first: Instant,
    /// Har den pratat EAPOL? Då blir det aldrig MAC-inloggning eller gäst.
    eapol: bool,
    /// Användaren, när `hostapd` säger att den är godkänd.
    user: Option<String>,
    mab: Mab,
    /// Ordningen den godkändes i: den första bestämmer portens VLAN.
    order: Option<u64>,
}

impl Station {
    fn new(now: Instant) -> Station {
        Station {
            first: now,
            eapol: false,
            user: None,
            mab: Mab::Idle,
            order: None,
        }
    }
}

/// Finns det plats för `mac` bland portens stationer? När det är fullt får den
/// äldsta som inte är med längre (`keep`) lämna sin plats.
fn make_room(stations: &mut BTreeMap<String, Station>, mac: &str, keep: impl Fn(&String) -> bool) -> bool {
    if stations.len() < MAX_STATIONS || stations.contains_key(mac) {
        return true;
    }
    let old = stations
        .iter()
        .filter(|(m, _)| !keep(m))
        .min_by_key(|(_, s)| s.first)
        .map(|(m, _)| m.clone());
    old.is_some_and(|m| stations.remove(&m).is_some())
}

/// Vad en station gör anspråk på.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Claim {
    /// Godkänd med 802.1X: användaren och serverns VLAN.
    Dot1x(String, Result<Option<u16>, &'static str>),
    /// Godkänd på sin MAC-adress.
    Mab(Result<Option<u16>, &'static str>),
    /// Nekad inloggning.
    Failed,
    /// Varken 802.1X eller MAC-inloggning: kan bli gäst.
    Silent,
    Waiting,
}

/// Hur en station släpps in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Method {
    Dot1x(String),
    Mab,
    Guest,
    Fail,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Decision {
    /// VLAN:et porten ska stå i. `None` = det ritningen säger.
    pub vlan: Option<u16>,
    pub admit: BTreeMap<String, Method>,
    pub denied: BTreeMap<String, String>,
}

/// Vilka porten ska släppa in och i vilket VLAN. `claims` står i den ordning
/// de godkändes: 802.1X går före MAC-inloggning.
pub(super) fn decide(
    spec: &PortSpec,
    ovs: bool,
    known: &BTreeSet<u16>,
    claims: &[(String, Claim)],
) -> Decision {
    // VLAN:et porten har utan tilldelning. 0 = inget (Open vSwitch).
    let own = match spec.orig {
        Orig::Access(v) => v,
        _ if ovs => 0,
        _ => 1,
    };
    let allowed = |v: u16| -> Result<(), String> {
        if spec.orig == Orig::Trunk {
            Err(trf(format!("VLAN {v}: porten är en trunk")))
        } else if !known.contains(&v) {
            Err(trf(format!("VLAN {v} finns inte i switchen")))
        } else {
            Ok(())
        }
    };
    let mut out = Decision::default();
    let mut chosen: Option<u16> = None;
    let mut approved = false;
    let ranked = claims
        .iter()
        .filter(|c| matches!(c.1, Claim::Dot1x(..)))
        .chain(claims.iter().filter(|c| matches!(c.1, Claim::Mab(_))));
    for (mac, claim) in ranked {
        let (vlan, method) = match claim {
            Claim::Dot1x(user, v) => (v, Method::Dot1x(user.clone())),
            Claim::Mab(v) => (v, Method::Mab),
            _ => continue,
        };
        approved = true;
        let vlan = match vlan {
            Err(e) => Err(tr(e).to_string()),
            Ok(Some(v)) => allowed(*v).map(|()| *v),
            Ok(None) => Ok(own),
        };
        match vlan {
            Err(e) => {
                out.denied.insert(mac.clone(), e);
            }
            Ok(v) if chosen.is_some_and(|c| c != v) => {
                out.denied
                    .insert(mac.clone(), tr("porten används redan i ett annat VLAN").into());
            }
            Ok(v) => {
                chosen = Some(v);
                out.admit.insert(mac.clone(), method);
            }
        }
    }
    if !approved {
        let rescue = [
            (spec.fail, Claim::Failed, Method::Fail),
            (spec.guest, Claim::Silent, Method::Guest),
        ];
        for (vlan, wanted, method) in rescue {
            let Some(v) = vlan else { continue };
            let macs: Vec<&String> = claims.iter().filter(|c| c.1 == wanted).map(|c| &c.0).collect();
            if macs.is_empty() {
                continue;
            }
            match allowed(v) {
                Ok(()) => {
                    chosen = Some(v);
                    for m in macs {
                        out.admit.insert(m.clone(), method.clone());
                    }
                    break;
                }
                Err(e) => {
                    for m in macs {
                        out.denied.insert(m.clone(), e.clone());
                    }
                }
            }
        }
    }
    out.vlan = chosen.filter(|v| *v != own);
    out
}

struct Port {
    spec: PortSpec,
    /// Familj och tabell i nftables.
    table: String,
    /// Open vSwitch-bryggan och flödets åtgärd, tomma för en Linuxbrygga.
    br: String,
    actions: String,
    stations: BTreeMap<String, Station>,
    /// Det VLAN porten fått utöver ritningen.
    vlan: Option<u16>,
    open: BTreeMap<String, Method>,
    link: bool,
    /// Stationer med 802.1X före ett kabelavbrott: de får en ny fråga.
    again: BTreeSet<String>,
    /// Frågor efter ett kabelavbrott som datorn inte svarat på: (nästa försök,
    /// antal försök kvar).
    renew: BTreeMap<String, (Instant, u32)>,
    /// Nekanden som redan står i loggen.
    logged: BTreeMap<String, String>,
    dhcp: Option<JoinHandle<()>>,
    dhcp_again: bool,
}

struct Vakt {
    args: Args,
    secret: String,
    ports: Vec<Port>,
    mab: UdpSocket,
    replies: Replies,
    mab_pending: BTreeMap<u8, MabQuery>,
    mab_id: u8,
    order: u64,
    nas: Ipv4Addr,
}

struct MabQuery {
    port: usize,
    mac: String,
    auth: [u8; 16],
    packet: Vec<u8>,
    sent: Instant,
    tries: u32,
}

fn log(dir: &str, text: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .append(true)
        .open(format!("{dir}/auth.log"))
    {
        let _ = writeln!(f, "{text}");
    }
}

/// Kör ett kommando. Fel skrivs i `error.log` (vaktens stderr) om `quiet` är
/// falskt.
fn sh(argv: &[&str], quiet: bool) -> bool {
    let out = Command::new(argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            if !quiet {
                eprintln!(
                    "{}: {}",
                    argv.join(" "),
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
            false
        }
        Err(e) => {
            eprintln!("{}: {e}", argv[0]);
            false
        }
    }
}

fn output(argv: &[&str]) -> String {
    Command::new(argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let ok = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    assert!(ok.is_ok(), "{}", tr("/dev/urandom går inte att läsa"));
    b
}

fn carrier(devs: &[String]) -> bool {
    devs.iter().any(|d| {
        std::fs::read_to_string(format!("/sys/class/net/{d}/carrier")).is_ok_and(|s| s.trim() == "1")
    })
}

/// Adresserna i mängden `seen`: (enhet, adress).
fn seen(table: &str) -> Vec<(String, String)> {
    let (family, name) = table.split_once(' ').unwrap_or_default();
    parse_seen(&output(&["nft", "-j", "list", "set", family, name, "seen"]))
}

pub(super) fn parse_seen(json: &str) -> Vec<(String, String)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in v["nftables"].as_array().into_iter().flatten() {
        for e in item["set"]["elem"].as_array().into_iter().flatten() {
            let val = if e["elem"].is_object() {
                &e["elem"]["val"]
            } else {
                e
            };
            if let Some([dev, mac]) = val["concat"].as_array().map(Vec::as_slice)
                && let (Some(dev), Some(mac)) = (dev.as_str(), mac.as_str())
                && let Some(mac) = crate::model::mac_normalized(mac)
            {
                out.push((dev.to_string(), mac));
            }
        }
    }
    out
}

/// En fråga som väntar på svar: autentiserare, port, adress och tid.
type Question = ([u8; 16], usize, String, Instant);

/// Serverns svar per (port, adress), skrivna av mellanhanden.
type Replies = Arc<Mutex<BTreeMap<(usize, String), Reply>>>;

/// Mellanhanden mellan `hostapd` och servern. Den har en egen tråd, så att en
/// inloggnings många paket inte väntar på portarnas varv.
struct Relay {
    listen: UdpSocket,
    /// Ett mot servern för varje källa hos `hostapd`, så att dess nummer inte
    /// krockar.
    upstream: Vec<UdpSocket>,
    secret: String,
    dir: String,
    /// Portarnas namn, i ordning.
    names: Vec<String>,
    /// `hostapd`s källor, i samma ordning som `upstream`.
    sources: Vec<SocketAddr>,
    /// (källa, nummer) -> frågans autentiserare, port, adress och tid.
    pending: BTreeMap<(usize, u8), Question>,
    replies: Replies,
}

impl Relay {
    fn run(mut self) {
        let mut buf = [0u8; packet::MAX_LEN];
        while !STOP.load(Ordering::SeqCst) {
            poll(
                std::iter::once(&self.listen).chain(&self.upstream),
                Duration::from_millis(200),
            );
            // Frågor från hostapd går oförändrade till servern.
            for _ in 0..64 {
                let Ok((n, from)) = self.listen.recv_from(&mut buf) else {
                    break;
                };
                self.question(from, &buf[..n]);
            }
            for slot in 0..self.sources.len() {
                for _ in 0..64 {
                    let Ok(n) = self.upstream[slot].recv(&mut buf) else {
                        break;
                    };
                    self.answer(slot, &buf[..n]);
                }
            }
        }
    }

    fn question(&mut self, from: SocketAddr, data: &[u8]) {
        let Some(p) = Packet::parse(data).filter(|p| p.code == packet::ACCESS_REQUEST) else {
            return;
        };
        let slot = match self.sources.iter().position(|s| *s == from) {
            Some(s) => s,
            None if self.sources.len() < self.upstream.len() => {
                self.sources.push(from);
                self.sources.len() - 1
            }
            // `hostapd` har bytt uttag: börja om med platserna.
            None => {
                self.sources = vec![from];
                self.pending.clear();
                0
            }
        };
        let port = p
            .attr(packet::NAS_IDENTIFIER)
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.rsplit_once("-eap")?.1.parse::<usize>().ok())
            .filter(|i| *i < self.names.len());
        let mac = p.attr(packet::CALLING_STATION_ID).and_then(packet::station);
        let now = Instant::now();
        self.pending
            .retain(|_, v| now.duration_since(v.3) < Duration::from_secs(30));
        if let (Some(port), Some(mac)) = (port, mac)
            && self.pending.len() < MAX_PENDING
        {
            self.pending
                .insert((slot, p.id), (p.authenticator, port, mac, now));
        }
        let _ = self.upstream[slot].send(p.raw);
    }

    fn answer(&mut self, slot: usize, data: &[u8]) {
        let Some(p) = Packet::parse(data) else { return };
        let Some((auth, port, mac, _)) = self.pending.get(&(slot, p.id)) else {
            return;
        };
        if !p.verify_reply(auth, &self.secret) {
            eprintln!("{}", tr("ett svar från servern har fel signatur och kastades"));
            return;
        }
        let key = (*port, mac.clone());
        match p.code {
            packet::ACCESS_ACCEPT => {
                self.remember(key, Reply::Accept(p.vlan()));
            }
            packet::ACCESS_REJECT => {
                log(
                    &self.dir,
                    &format!("port {}: inloggningen nekades ({})", self.names[key.0], key.1),
                );
                self.remember(key, Reply::Reject);
            }
            _ => {}
        }
        // Svaret vidare först när det är noterat.
        let _ = self.listen.send_to(p.raw, self.sources[slot]);
    }

    fn remember(&self, key: (usize, String), reply: Reply) {
        if let Ok(mut r) = self.replies.lock() {
            r.insert(key, reply);
        }
    }
}

/// Väntar tills något av uttagen har ett paket, högst `timeout`.
fn poll<'a>(sockets: impl Iterator<Item = &'a UdpSocket>, timeout: Duration) {
    let mut fds: Vec<libc::pollfd> = sockets
        .map(|s| libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let ms = i32::try_from(timeout.as_millis()).unwrap_or(500);
    // SAFETY: vektorn lever under anropet och längden stämmer.
    unsafe {
        libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms);
    }
}

/// En station som `hostapd` känner till.
struct Listed {
    mac: String,
    user: Option<String>,
    /// Har datorn skickat några EAPOL-ramar?
    answered: bool,
}

impl Vakt {
    fn cli(&self, i: usize, args: &[&str]) -> String {
        let ctrl = format!("{}/ctrl", self.args.dir);
        let ifname = format!("eap{i}");
        let mut argv = vec![
            "timeout",
            "3",
            "/usr/sbin/hostapd_cli",
            "-p",
            &ctrl,
            "-s",
            &self.args.dir,
            "-i",
            &ifname,
        ];
        argv.extend(args);
        output(&argv)
    }

    /// Godkända stationer (och alla som pratat EAPOL) enligt `hostapd`.
    fn stations(&self, i: usize) -> Vec<Listed> {
        self.cli(i, &["list_sta"])
            .lines()
            .filter_map(crate::model::mac_normalized)
            .take(MAX_STATIONS)
            .map(|mac| {
                let reply = self.cli(i, &["sta", &mac]);
                let value = |key: &str| reply.lines().find_map(|l| l.strip_prefix(key));
                let user = value("flags=")
                    .is_some_and(|f| f.contains("[AUTHORIZED]"))
                    .then(|| {
                        // Namnet kommer från datorn.
                        value("dot1xAuthSessionUserName=")
                            .unwrap_or("")
                            .chars()
                            .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(*c))
                            .take(64)
                            .collect()
                    });
                let answered = value("dot1xAuthEapolFramesRx=").is_some_and(|n| n.trim() != "0");
                Listed { mac, user, answered }
            })
            .collect()
    }

    fn table(&self, i: usize) -> (&str, &str) {
        self.ports[i].table.split_once(' ').unwrap_or_default()
    }

    /// Stänger porten för `macs`, eller helt.
    fn close(&mut self, i: usize, macs: &[String], all: bool) {
        let (family, name) = self.table(i);
        let p = &self.ports[i];
        for mac in macs {
            for dev in &p.spec.devs {
                let element = format!("delete element {family} {name} auth {{ \"{dev}\" . {mac} }}");
                sh(&["nft", &element], true);
                if !p.br.is_empty() {
                    let filter = format!(
                        "cookie={:#018x}/-1,in_port={dev},dl_src={mac}",
                        dot1x::COOKIE_AUTH
                    );
                    sh(&["ovs-ofctl", "del-flows", &p.br, &filter], false);
                }
            }
        }
        if all {
            for dev in &p.spec.devs {
                let element = format!("delete element {family} {name} open {{ \"{dev}\" }}");
                sh(&["nft", &element], true);
                if !p.br.is_empty() {
                    let filter = format!("cookie={:#018x}/-1,in_port={dev}", dot1x::COOKIE_AUTH);
                    sh(&["ovs-ofctl", "del-flows", &p.br, &filter], false);
                }
            }
        }
        let p = &mut self.ports[i];
        for mac in macs {
            p.open.remove(mac);
        }
        if all {
            p.open.clear();
        }
    }

    /// Sätter portens VLAN (`None` = ritningens). Porten ska vara stängd.
    fn set_vlan(&mut self, i: usize, to: Option<u16>) -> bool {
        let p = &self.ports[i];
        if p.spec.orig == Orig::Trunk {
            return true;
        }
        let name = p.spec.name.clone();
        let own = match p.spec.orig {
            Orig::Access(v) => Some(v),
            _ => None,
        };
        let ok = if self.args.ovs {
            match to.map(|v| format!("tag={v}")) {
                Some(tag) => sh(
                    &["ovs-vsctl", "set", "port", &name, &tag, "vlan_mode=access"],
                    false,
                ),
                None => {
                    let tag = own.map(|v| format!("tag={v}"));
                    let mut argv = vec!["ovs-vsctl", "--", "clear", "port", &name, "vlan_mode"];
                    match &tag {
                        Some(t) => argv.extend(["--", "set", "port", &name, t]),
                        None => argv.extend(["--", "clear", "port", &name, "tag"]),
                    }
                    sh(&argv, false)
                }
            }
        } else {
            let want = to.or(own).unwrap_or(1);
            let vid = want.to_string();
            let ok = sh(
                &[
                    "bridge", "vlan", "add", "dev", &name, "vid", &vid, "pvid", "untagged",
                ],
                false,
            );
            // Bara det nya VLAN:et får vara kvar.
            let now = output(&["bridge", "-j", "vlan", "show", "dev", &name]);
            for old in vlans_of(&now).into_iter().filter(|v| *v != want) {
                sh(
                    &["bridge", "vlan", "del", "dev", &name, "vid", &old.to_string()],
                    false,
                );
            }
            ok
        };
        if ok {
            self.ports[i].vlan = to;
        }
        ok
    }

    /// Öppnar (eller förnyar) porten för `admit`.
    fn open(&mut self, i: usize, admit: &BTreeMap<String, Method>) {
        let (family, name) = self.table(i);
        let p = &self.ports[i];
        let join = |f: &dyn Fn(&String) -> String| p.spec.devs.iter().map(f).collect::<Vec<_>>().join(", ");
        let open = format!("{{ {}", join(&|d| format!("\"{d}\"")));
        let mut done = BTreeMap::new();
        for (mac, method) in admit {
            let auth = format!("{{ {}", join(&|d| format!("\"{d}\" . {mac}")));
            let flows = p.br.is_empty()
                || p.spec.devs.iter().all(|dev| {
                    let flow = format!(
                        "cookie={:#018x},table=0,priority=350,in_port={dev},dl_src={mac},hard_timeout={LEASE_SECS} actions={}",
                        dot1x::COOKIE_AUTH, p.actions
                    );
                    sh(&["ovs-ofctl", "add-flow", &p.br, &flow], false)
                });
            // Ta bort och lägg till i samma transaktion förnyar livstiden.
            let script = format!(
                "add element {family} {name} auth {auth} }}; delete element {family} {name} auth {auth} }}; \
                 add element {family} {name} auth {auth} timeout {LEASE_SECS}s }}; \
                 add element {family} {name} open {open} }}; delete element {family} {name} open {open} }}; \
                 add element {family} {name} open {open} timeout {LEASE_SECS}s }}"
            );
            if flows && sh(&["nft", &script], false) {
                done.insert(mac.clone(), method.clone());
            }
        }
        self.ports[i].open.extend(done);
    }

    /// Startar om DHCP-klienten i andra änden, så att den får en adress i det
    /// nät porten nu hör till.
    fn restart_dhcp(&mut self, i: usize) {
        let p = &mut self.ports[i];
        let Some((ns, iface)) = p.spec.client.clone() else {
            return;
        };
        if p.dhcp.as_ref().is_some_and(|h| !h.is_finished()) {
            p.dhcp_again = true;
            return;
        }
        p.dhcp_again = false;
        p.dhcp = Some(std::thread::spawn(move || {
            let Some(client) = dhcp::installed_client() else {
                return;
            };
            let run = |inside: bool, argv: Vec<String>| {
                let mut a: Vec<&str> = if inside {
                    vec!["ip", "netns", "exec", &ns]
                } else {
                    Vec::new()
                };
                a.extend(argv.iter().map(String::as_str));
                // Klienten går i bakgrunden: ingen utdata att vänta på.
                let _ = Command::new(a[0])
                    .args(&a[1..])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            };
            if client == dhcp::Client::Dhclient {
                run(false, dhclient::stop_argv(&ns, &iface, false));
                run(true, dhclient::apply_argv(&ns, &iface, false));
            } else {
                let (pid, _) = dhcp::client_paths(&ns, &iface);
                run(false, dhcp::stop_argv(&pid));
                run(
                    true,
                    vec![
                        "ip".into(),
                        "-4".into(),
                        "addr".into(),
                        "flush".into(),
                        "dev".into(),
                        iface.clone(),
                    ],
                );
            }
            run(true, dhcp::client_argv(client, &ns, &iface));
        }));
    }

    /// Stänger porten, återställer VLAN:et och glömmer stationerna.
    fn reset(&mut self, i: usize, deauth: bool) {
        self.close(i, &[], true);
        if self.ports[i].vlan.is_some() {
            self.set_vlan(i, None);
        }
        let macs: Vec<String> = self.ports[i].stations.keys().cloned().collect();
        let (family, name) = self.table(i);
        for mac in &macs {
            for dev in &self.ports[i].spec.devs {
                let element = format!("delete element {family} {name} seen {{ \"{dev}\" . {mac} }}");
                sh(&["nft", &element], true);
            }
        }
        for mac in macs {
            if deauth && self.ports[i].stations[&mac].eapol {
                self.cli(i, &["deauthenticate", &mac]);
                self.ports[i].again.insert(mac.clone());
            }
            if let Ok(mut r) = self.replies.lock() {
                r.remove(&(i, mac));
            }
        }
        self.mab_pending.retain(|_, q| q.port != i);
        self.ports[i].stations.clear();
        self.ports[i].renew.clear();
        self.ports[i].logged.clear();
    }

    /// Frågar om en dator som inte svarat sedan kabeln kom tillbaka.
    fn renew(&mut self, i: usize, listed: &[Listed], now: Instant) {
        let due: Vec<(String, u32)> = self.ports[i]
            .renew
            .iter()
            .filter(|(_, (at, _))| now >= *at)
            .map(|(m, (_, left))| (m.clone(), *left))
            .collect();
        for (mac, left) in due {
            let known = listed.iter().find(|l| l.mac == mac);
            if left == 0 || known.is_some_and(|l| l.user.is_some() || l.answered) {
                self.ports[i].renew.remove(&mac);
                continue;
            }
            // En station `hostapd` redan har frågas om; `new_sta` gör då inget.
            if known.is_some() {
                self.cli(i, &["raw", "EAPOL_REAUTH", &mac]);
            } else {
                self.cli(i, &["new_sta", &mac]);
            }
            self.ports[i].renew.insert(mac, (now + RENEW_AGAIN, left - 1));
        }
    }

    /// Ett varv för en port.
    fn tick(&mut self, i: usize, now: Instant, heard: &[(String, String)]) {
        let dir = self.args.dir.clone();
        let name = self.ports[i].spec.name.clone();
        let link = carrier(&self.ports[i].spec.devs);
        if !link {
            if self.ports[i].link {
                log(&dir, &trf(format!("port {name}: kabeln nere")));
                self.reset(i, true);
                self.ports[i].link = false;
                self.status(i);
            }
            return;
        }
        if !self.ports[i].link {
            self.ports[i].link = true;
            for mac in std::mem::take(&mut self.ports[i].again) {
                // `hostapd` frågar datorn vem den är, så att den loggar in igen.
                // Först en stund efter att länken kommit upp, och sedan om tills
                // datorn svarar.
                self.ports[i]
                    .renew
                    .insert(mac.clone(), (now + RENEW_FIRST, RENEW_TRIES));
                let mut s = Station::new(now);
                s.eapol = true;
                self.ports[i].stations.insert(mac, s);
            }
        }
        let listed = self.stations(i);
        self.renew(i, &listed, now);
        let p = &mut self.ports[i];
        for s in p.stations.values_mut() {
            s.user = None;
        }
        let current: BTreeSet<String> = listed.iter().map(|l| l.mac.clone()).collect();
        for Listed { mac, user, .. } in listed {
            if !make_room(&mut p.stations, &mac, |m| {
                current.contains(m) || p.open.contains_key(m)
            }) {
                continue;
            }
            let s = p.stations.entry(mac).or_insert_with(|| Station::new(now));
            s.eapol = true;
            s.user = user;
        }
        for (_, mac) in heard.iter().filter(|h| p.spec.devs.contains(&h.0)) {
            if p.stations.len() < MAX_STATIONS && !p.stations.contains_key(mac) {
                p.stations.insert(mac.clone(), Station::new(now));
            }
        }
        // MAC-inloggning för dem som inte svarat på 802.1X i tid.
        let wait = Duration::from_secs(u64::from(p.spec.wait));
        let ask: Vec<String> = p
            .stations
            .iter()
            .filter(|(_, s)| {
                p.spec.mab
                    && !s.eapol
                    && now.duration_since(s.first) >= wait
                    && match s.mab {
                        Mab::Idle => true,
                        Mab::Silent(at) => now >= at,
                        _ => false,
                    }
            })
            .map(|(m, _)| m.clone())
            .collect();
        for mac in ask {
            self.ask_mab(i, mac, now);
        }
        let known = &self.ports[i].stations;
        let replies = self
            .replies
            .lock()
            .map(|mut r| {
                // Svar för adresser som inte längre följs.
                if r.len() > MAX_PENDING {
                    r.retain(|(port, mac), _| *port != i || known.contains_key(mac));
                }
                r.clone()
            })
            .unwrap_or_default();
        let mut claims: Vec<(u64, String, Claim)> = Vec::new();
        let p = &mut self.ports[i];
        for (mac, s) in &mut p.stations {
            let claim = if let Some(user) = &s.user {
                match replies.get(&(i, mac.clone())) {
                    Some(Reply::Accept(v)) => Claim::Dot1x(user.clone(), *v),
                    _ => Claim::Waiting,
                }
            } else if s.eapol {
                if replies.get(&(i, mac.clone())) == Some(&Reply::Reject) {
                    Claim::Failed
                } else {
                    Claim::Waiting
                }
            } else if now.duration_since(s.first) < wait {
                Claim::Waiting
            } else if !p.spec.mab {
                Claim::Silent
            } else {
                match &s.mab {
                    Mab::Accepted(v) => Claim::Mab(*v),
                    Mab::Rejected => Claim::Silent,
                    _ => Claim::Waiting,
                }
            };
            if matches!(claim, Claim::Dot1x(..) | Claim::Mab(_)) {
                if s.order.is_none() {
                    self.order += 1;
                    s.order = Some(self.order);
                }
            } else {
                s.order = None;
            }
            claims.push((s.order.unwrap_or(u64::MAX), mac.clone(), claim));
        }
        claims.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        let claims: Vec<(String, Claim)> = claims.into_iter().map(|c| (c.1, c.2)).collect();
        let want = decide(&p.spec, self.args.ovs, &self.args.vlans, &claims);
        self.apply(i, want);
        self.status(i);
    }

    /// Gör porten som beslutet säger.
    fn apply(&mut self, i: usize, want: Decision) {
        let dir = self.args.dir.clone();
        let name = self.ports[i].spec.name.clone();
        let p = &mut self.ports[i];
        p.logged.retain(|m, _| want.denied.contains_key(m));
        for (mac, why) in &want.denied {
            if p.logged.get(mac) != Some(why) {
                log(&dir, &trf(format!("port {name}: nekad ({mac}): {why}")));
                p.logged.insert(mac.clone(), why.clone());
            }
        }
        let before = p.open.clone();
        let moved = p.vlan != want.vlan;
        // Spärren stängs innan VLAN:et byts.
        if moved || want.admit.is_empty() {
            if !before.is_empty() {
                self.close(i, &before.keys().cloned().collect::<Vec<_>>(), true);
            }
            if moved && !self.set_vlan(i, want.vlan) {
                return;
            }
        } else {
            let gone: Vec<String> = before
                .iter()
                .filter(|(m, how)| want.admit.get(*m) != Some(how))
                .map(|(m, _)| m.clone())
                .collect();
            if !gone.is_empty() {
                self.close(i, &gone, false);
            }
        }
        self.open(i, &want.admit);
        let vlan = self.ports[i]
            .vlan
            .map_or_else(String::new, |v| format!(", VLAN {v}"));
        let now = self.ports[i].open.clone();
        for (mac, how) in &before {
            if now.get(mac) != Some(how) {
                log(&dir, &format!("port {name}: utloggad ({mac})"));
            }
        }
        for (mac, how) in &now {
            if before.get(mac) != Some(how) || moved {
                let text = match how {
                    Method::Dot1x(user) => trf(format!("godkänd för {user} ({mac}){vlan}")),
                    Method::Mab => trf(format!("MAC-inloggning godkänd ({mac}){vlan}")),
                    Method::Guest => trf(format!("gäst ({mac}){vlan}")),
                    Method::Fail => trf(format!("nekad-VLAN ({mac}){vlan}")),
                };
                log(&dir, &format!("port {name}: {text}"));
            }
        }
        if !now.is_empty() && (before.is_empty() || moved) {
            self.restart_dhcp(i);
        }
    }

    fn status(&self, i: usize) {
        let p = &self.ports[i];
        let vlan = p.vlan.map_or_else(String::new, |v| format!(", VLAN {v}"));
        let mut text: String = p
            .open
            .iter()
            .map(|(mac, how)| match how {
                Method::Dot1x(user) => format!("godkänd: {user} ({mac}), 802.1X{vlan}\n"),
                Method::Mab => format!("godkänd: {mac} ({mac}), MAB{vlan}\n"),
                Method::Guest => format!("gäst: ({mac}){vlan}\n"),
                Method::Fail => format!("nekad-VLAN: ({mac}){vlan}\n"),
            })
            .collect();
        if text.is_empty() {
            text = "spärrad\n".into();
        }
        let path = format!("{}/eap{i}.status", self.args.dir);
        if std::fs::read_to_string(&path).ok().as_deref() != Some(&text) {
            let _ = std::fs::write(path, text);
        }
    }

    fn ask_mab(&mut self, i: usize, mac: String, now: Instant) {
        if self.mab_pending.len() >= MAX_PENDING / 2 {
            return;
        }
        while self.mab_pending.contains_key(&self.mab_id) {
            self.mab_id = self.mab_id.wrapping_add(1);
        }
        let id = self.mab_id;
        self.mab_id = self.mab_id.wrapping_add(1);
        let auth = random::<16>();
        let packet = packet::mab_request(id, &auth, &mac, &self.secret, self.nas);
        let _ = self.mab.send(&packet);
        if let Some(s) = self.ports[i].stations.get_mut(&mac) {
            s.mab = Mab::Pending;
        }
        self.mab_pending.insert(
            id,
            MabQuery {
                port: i,
                mac,
                auth,
                packet,
                sent: now,
                tries: 1,
            },
        );
    }

    fn mab_timeouts(&mut self, now: Instant) {
        let mut lost = Vec::new();
        for (id, q) in &mut self.mab_pending {
            if now.duration_since(q.sent) < MAB_TIMEOUT {
                continue;
            }
            if q.tries >= MAB_TRIES {
                lost.push(*id);
            } else {
                q.tries += 1;
                q.sent = now;
                let _ = self.mab.send(&q.packet);
            }
        }
        for id in lost {
            let Some(q) = self.mab_pending.remove(&id) else {
                continue;
            };
            if let Some(s) = self.ports[q.port].stations.get_mut(&q.mac) {
                s.mab = Mab::Silent(now + MAB_AGAIN);
                log(
                    &self.args.dir,
                    &trf(format!(
                        "port {}: inget svar på MAC-inloggningen ({})",
                        self.ports[q.port].spec.name, q.mac
                    )),
                );
            }
        }
    }

    /// Tar emot svaren på MAC-inloggningarna.
    fn receive(&mut self) {
        let mut buf = [0u8; packet::MAX_LEN];
        for _ in 0..64 {
            let Ok(n) = self.mab.recv(&mut buf) else {
                break;
            };
            self.mab_answer(&buf[..n]);
        }
    }

    fn mab_answer(&mut self, data: &[u8]) {
        let Some(p) = Packet::parse(data) else { return };
        let Some(q) = self.mab_pending.get(&p.id) else {
            return;
        };
        if !p.verify_reply(&q.auth, &self.secret) {
            eprintln!(
                "{}",
                tr("ett svar på en MAC-inloggning har fel signatur och kastades")
            );
            return;
        }
        let state = match p.code {
            packet::ACCESS_ACCEPT => Mab::Accepted(p.vlan()),
            packet::ACCESS_REJECT => Mab::Rejected,
            _ => return,
        };
        let (port, mac) = (q.port, q.mac.clone());
        self.mab_pending.remove(&p.id);
        if state == Mab::Rejected {
            log(
                &self.args.dir,
                &trf(format!(
                    "port {}: MAC-inloggningen nekades ({mac})",
                    self.ports[port].spec.name
                )),
            );
        }
        if let Some(s) = self.ports[port].stations.get_mut(&mac) {
            s.mab = state;
        }
    }

    fn alive(&self) -> bool {
        self.cli(0, &["ping"]).trim() == "PONG"
    }
}

/// VLAN-numren i `bridge -j vlan show dev X`.
pub(super) fn vlans_of(json: &str) -> Vec<u16> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    v.as_array()
        .into_iter()
        .flatten()
        .flat_map(|p| p["vlans"].as_array().into_iter().flatten())
        .filter_map(|e| u16::try_from(e["vlan"].as_u64()?).ok())
        .collect()
}

fn run(args: Args) -> anyhow::Result<()> {
    let dir = args.dir.clone();
    let conf = std::fs::read_to_string(format!("{dir}/p0.conf"))?;
    let value = |key: &str| conf.lines().find_map(|l| l.strip_prefix(key)).map(str::to_string);
    let secret = value("auth_server_shared_secret=").context(tr("hemligheten saknas"))?;
    let server: Ipv4Addr = value(SERVER_COMMENT)
        .context(tr("serverns adress saknas"))?
        .parse()?;
    let nas: Ipv4Addr = value("own_ip_addr=").context(tr("adressen saknas"))?.parse()?;
    let mut ports = Vec::new();
    for (i, spec) in args.ports.iter().enumerate() {
        let text = std::fs::read_to_string(format!("{dir}/eap{i}.port"))?;
        let mut w = text.split_whitespace();
        let (Some(devs), Some(family), Some(name)) = (w.next(), w.next(), w.next()) else {
            bail!("{}", trf(format!("eap{i}.port är fel")));
        };
        if devs != spec.devs.join(",") {
            bail!("{}", trf(format!("eap{i}.port gäller en annan port")));
        }
        ports.push(Port {
            spec: spec.clone(),
            table: format!("{family} {name}"),
            br: w.next().unwrap_or("").to_string(),
            actions: w.next().unwrap_or("").to_string(),
            stations: BTreeMap::new(),
            vlan: None,
            open: BTreeMap::new(),
            link: true,
            again: BTreeSet::new(),
            renew: BTreeMap::new(),
            logged: BTreeMap::new(),
            dhcp: None,
            dhcp_again: false,
        });
    }
    let sockets = sockets(args.id(), server, ports.len() + 4)?;
    for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: hanteraren sätter bara en atomär flagga.
        unsafe { libc::signal(s, on_signal as *const () as libc::sighandler_t) };
    }
    let replies = Replies::default();
    let relay = Relay {
        listen: sockets.listen,
        upstream: sockets.upstream,
        secret: secret.clone(),
        dir: dir.clone(),
        names: ports.iter().map(|p| p.spec.name.clone()).collect(),
        sources: Vec::new(),
        pending: BTreeMap::new(),
        replies: replies.clone(),
    };
    let relay = std::thread::spawn(move || relay.run());
    let mut vakt = Vakt {
        args,
        secret,
        ports,
        mab: sockets.mab,
        replies,
        mab_pending: BTreeMap::new(),
        mab_id: 0,
        order: 0,
        nas,
    };
    // En tidigare vakt kan ha lämnat ett annat VLAN efter sig.
    for i in 0..vakt.ports.len() {
        vakt.set_vlan(i, None);
    }
    std::fs::write(format!("{dir}/watch.pid"), format!("{}\n", std::process::id()))?;
    let mut next = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        vakt.receive();
        let now = Instant::now();
        if now >= next {
            next = now + TICK;
            if vakt.alive() {
                let table = vakt.ports[0].table.clone();
                let heard = seen(&table);
                for i in 0..vakt.ports.len() {
                    vakt.tick(i, now, &heard);
                    vakt.receive();
                }
            } else {
                // Utan `hostapd` står ingen port öppen.
                for i in 0..vakt.ports.len() {
                    if !vakt.ports[i].stations.is_empty() || !vakt.ports[i].open.is_empty() {
                        vakt.reset(i, false);
                        vakt.status(i);
                    }
                }
            }
            vakt.mab_timeouts(now);
            for i in 0..vakt.ports.len() {
                if vakt.ports[i].dhcp_again && vakt.ports[i].dhcp.as_ref().is_none_or(JoinHandle::is_finished)
                {
                    vakt.restart_dhcp(i);
                }
            }
        }
        poll(
            std::iter::once(&vakt.mab),
            next.saturating_duration_since(Instant::now()),
        );
    }
    let _ = relay.join();
    for i in 0..vakt.ports.len() {
        if let Some(h) = vakt.ports[i].dhcp.take() {
            let _ = h.join();
        }
        vakt.reset(i, false);
        vakt.status(i);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stationerna_har_ett_tak() {
        let start = Instant::now();
        let mut all = BTreeMap::new();
        for i in 0..100u64 {
            let mac = format!("02:00:00:00:00:{i:02x}");
            // Den första är inne och ska vara kvar hela tiden.
            if make_room(&mut all, &mac, |m| m.ends_with(":00")) {
                all.insert(mac, Station::new(start + Duration::from_secs(i)));
            }
            assert!(all.len() <= MAX_STATIONS);
        }
        assert!(all.contains_key("02:00:00:00:00:00") && all.contains_key("02:00:00:00:00:63"));
        assert!(!make_room(&mut all, "02:00:00:00:01:00", |_| true));
    }
}
