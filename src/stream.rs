//! Prova multicast i det byggda nätet: en enhet sänder en numrerad ström till
//! en grupp och andra tar emot den och räknar vad som kom fram.
//!
//! Sändaren och mottagaren är programmet självt (`natlabb mcast send|recv`)
//! i enhetens namnrymd, på enhetens labbadress. Tid och takt är begränsade,
//! grupperna likaså, och processerna avslutar sig själva när tiden är slut,
//! när den som startade dem dör eller när namnrymden har tagits bort. Testet
//! vägras om nätet har en väg ut ur datorn.

use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::model::{NodeId, NodeKind, Topology};
use crate::speedtest::Runner;

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "mcast";
pub const PORT: u16 = 47012;
pub const PPS_MAX: u32 = 1000;
pub const SECONDS_MAX: u32 = 60;
pub const RECEIVERS_MAX: usize = 8;
pub const DEFAULT_GROUP: &str = "239.1.1.1";
const TTL: u32 = 16;
const SIZE: usize = 200;
const MAGIC: &[u8; 4] = b"NLMC";
/// Mottagarna startar så här långt före sändaren (anmälan och trädbygge).
const LEAD: u64 = 3;
/// Och lyssnar så här länge efter att den har slutat.
const TAIL: u64 = 3;

/// Får gruppen användas? 239/8, 232/8 och 224.0.1.x, aldrig 224.0.0.x.
pub fn group_ok(s: &str) -> Option<Ipv4Addr> {
    let a: Ipv4Addr = s.trim().parse().ok()?;
    let o = a.octets();
    (o[0] == 239 || o[0] == 232 || o[..3] == [224, 0, 1]).then_some(a)
}

fn default_group() -> String {
    DEFAULT_GROUP.into()
}
fn default_pps() -> u32 {
    50
}
fn default_seconds() -> u32 {
    10
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Options {
    #[serde(default = "default_group")]
    pub group: String,
    /// Paket per sekund.
    #[serde(default = "default_pps")]
    pub pps: u32,
    #[serde(default = "default_seconds")]
    pub seconds: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            group: default_group(),
            pps: default_pps(),
            seconds: default_seconds(),
        }
    }
}

impl Options {
    pub fn check(&self) -> Result<(), String> {
        if group_ok(&self.group).is_none() {
            return Err("Gruppen ska ligga i 239.0.0.0/8, 232.0.0.0/8 eller 224.0.1.0/24.".into());
        }
        if !(1..=PPS_MAX).contains(&self.pps) {
            return Err(format!("Takten ska vara 1 till {PPS_MAX} paket per sekund."));
        }
        if !(1..=SECONDS_MAX).contains(&self.seconds) {
            return Err(format!("Tiden ska vara 1 till {SECONDS_MAX} sekunder."));
        }
        Ok(())
    }
}

// ------------------------------------------------------------ processerna

/// `recv GRUPP ADRESS SEKUNDER` eller `send GRUPP ADRESS TAKT SEKUNDER`.
pub fn args_ok(args: &[String]) -> bool {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let num = |s: &str, max: u32| {
        s.parse::<u32>().is_ok_and(|n| (1..=max).contains(&n)) && s.bytes().all(|b| b.is_ascii_digit())
    };
    let addr = |s: &str| {
        s.parse::<Ipv4Addr>()
            .is_ok_and(|a| !a.is_unspecified() && !a.is_multicast() && !a.is_broadcast())
    };
    match a.as_slice() {
        ["recv", g, at, secs] => {
            group_ok(g).is_some() && addr(at) && num(secs, SECONDS_MAX + (LEAD + TAIL) as u32)
        }
        ["send", g, at, pps, secs] => {
            group_ok(g).is_some() && addr(at) && num(pps, PPS_MAX) && num(secs, SECONDS_MAX)
        }
        _ => false,
    }
}

/// Finns den egna namnrymden kvar under något namn?
fn namespace_alive() -> bool {
    let Ok(me) = std::fs::metadata("/proc/self/ns/net") else {
        return true;
    };
    let Ok(dir) = std::fs::read_dir("/run/netns") else {
        return false;
    };
    dir.flatten()
        .any(|e| std::fs::metadata(e.path()).is_ok_and(|m| m.ino() == me.ino()))
}

fn receive(group: Ipv4Addr, at: Ipv4Addr, seconds: u64) -> io::Result<String> {
    let socket = UdpSocket::bind(SocketAddrV4::new(group, PORT))?;
    socket.join_multicast_v4(&group, &at)?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut seen = BTreeSet::new();
    let mut check = Instant::now();
    let mut buf = [0u8; 2048];
    while Instant::now() < end {
        if check.elapsed() > Duration::from_secs(1) {
            check = Instant::now();
            if !namespace_alive() {
                break;
            }
        }
        match socket.recv(&mut buf) {
            Ok(n) if n >= 12 && &buf[..4] == MAGIC => {
                let mut nr = [0u8; 8];
                nr.copy_from_slice(&buf[4..12]);
                // Ett tak, så att främmande trafik inte kan fylla minnet.
                if seen.len() < (PPS_MAX * SECONDS_MAX) as usize {
                    seen.insert(u64::from_be_bytes(nr));
                }
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(format!("{{\"received\":{}}}", seen.len()))
}

fn send(group: Ipv4Addr, at: Ipv4Addr, pps: u32, seconds: u32) -> io::Result<String> {
    let socket = UdpSocket::bind(SocketAddrV4::new(at, 0))?;
    socket.set_multicast_ttl_v4(TTL)?;
    let addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(at.octets()),
    };
    // SAFETY: pekaren och längden hör till `addr`, som lever över anropet.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            std::ptr::from_ref(&addr).cast(),
            size_of::<libc::in_addr>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let start = Instant::now();
    let total = u64::from(pps) * u64::from(seconds);
    let mut sent = 0u64;
    let mut packet = [0u8; SIZE];
    packet[..4].copy_from_slice(MAGIC);
    for nr in 0..total {
        let due = start + Duration::from_secs_f64(nr as f64 / f64::from(pps));
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        if nr % u64::from(pps) == 0 && !namespace_alive() {
            break;
        }
        packet[4..12].copy_from_slice(&nr.to_be_bytes());
        if socket.send_to(&packet, SocketAddrV4::new(group, PORT)).is_ok() {
            sent += 1;
        }
    }
    Ok(format!("{{\"sent\":{sent}}}"))
}

/// `natlabb mcast ...`. Returnerar programmets slutkod.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(args_ok(args), "mcast: otillåtna argument");
    // SAFETY: prctl rör inget minne.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }
    let num = |s: &str| s.parse::<u32>().unwrap_or(1);
    let group: Ipv4Addr = args[1].parse()?;
    let at: Ipv4Addr = args[2].parse()?;
    let out = if args[0] == "recv" {
        receive(group, at, u64::from(num(&args[3])))?
    } else {
        send(group, at, num(&args[3]), num(&args[4]))?
    };
    println!("{out}");
    Ok(())
}

// ------------------------------------------------------------ testet

/// argv för en process i enhetens namnrymd.
fn argv(ns: &str, args: &[String]) -> Vec<String> {
    let mut a: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    a.push(crate::rstpd::exe());
    a.push(COMMAND.into());
    a.extend_from_slice(args);
    a
}

pub fn recv_argv(ns: &str, o: &Options, at: Ipv4Addr) -> Vec<String> {
    let secs = u64::from(o.seconds) + LEAD + TAIL;
    argv(
        ns,
        &[
            "recv".into(),
            o.group.trim().into(),
            at.to_string(),
            secs.to_string(),
        ],
    )
}

pub fn send_argv(ns: &str, o: &Options, at: Ipv4Addr) -> Vec<String> {
    argv(
        ns,
        &[
            "send".into(),
            o.group.trim().into(),
            at.to_string(),
            o.pps.to_string(),
            o.seconds.to_string(),
        ],
    )
}

/// Finns det en väg ut ur datorn i det nät som `from` sitter i?
pub fn leaves_lab(t: &Topology, from: NodeId) -> Option<String> {
    let mut seen = BTreeSet::from([from]);
    let mut queue = VecDeque::from([from]);
    while let Some(id) = queue.pop_front() {
        let Some(n) = t.node(id) else { continue };
        if matches!(n.kind, NodeKind::External | NodeKind::Azure) {
            return Some(format!("`{}` går ut ur labbet", n.name));
        }
        if n.kind.is_switch() && !n.switch.vxlans.is_empty() {
            return Some(format!("switchen `{}` har en VXLAN-tunnel ut ur datorn", n.name));
        }
        for l in t.links_of(id) {
            let other = if l.a.node == id { l.b.node } else { l.a.node };
            if seen.insert(other) {
                queue.push_back(other);
            }
        }
    }
    None
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Receiver {
    pub device: String,
    pub received: u64,
    pub lost: u64,
    /// Varför mottagaren inte kunde lyssna.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Report {
    pub from: String,
    pub options: Options,
    pub sent: u64,
    pub receivers: Vec<Receiver>,
}

impl Report {
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![format!(
            "{} skickade {} paket till {} ({} per sekund i {} s)",
            self.from, self.sent, self.options.group, self.options.pps, self.options.seconds
        )];
        for r in &self.receivers {
            v.push(match &r.error {
                Some(e) => format!("{}: {e}", r.device),
                None => format!(
                    "{}: {} mottagna, {} förlorade ({} %)",
                    r.device,
                    r.received,
                    r.lost,
                    (r.lost * 100).checked_div(self.sent).unwrap_or(0)
                ),
            });
        }
        v
    }
}

fn count(out: &str, key: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(out.trim()).ok()?[key].as_u64()
}

/// Sänder från `from` och tar emot i `to`. Nätet ska vara byggt.
pub fn test(
    run: &Runner,
    t: &Topology,
    from: &str,
    to: &[String],
    o: &Options,
    cancel: &AtomicBool,
    progress: &dyn Fn(&str),
) -> Result<Report, String> {
    o.check()?;
    if to.is_empty() || to.len() > RECEIVERS_MAX {
        return Err(format!("Välj 1 till {RECEIVERS_MAX} mottagare."));
    }
    let node = |name: &str| {
        t.nodes
            .iter()
            .find(|n| n.name == name)
            .ok_or_else(|| format!("Det finns ingen enhet som heter {name}."))
    };
    let from_node = node(from)?;
    for n in std::iter::once(Ok(from_node)).chain(to.iter().map(|n| node(n))) {
        let n = n?;
        if n.netns().is_none() || matches!(n.kind, NodeKind::Container) {
            return Err(format!(
                "Multicast går inte att prova med {}: välj en dator, router eller värd.",
                n.name
            ));
        }
        if let Some(why) = leaves_lab(t, n.id) {
            return Err(format!("Multicast skickas bara i slutna labb, men {why}."));
        }
    }
    // Adressen läses ur det byggda nätet, på ett gränssnitt med kabel.
    let address = |name: &str| -> Result<(String, Ipv4Addr), String> {
        let n = node(name)?;
        let ns = n.netns().ok_or("saknar namnrymd")?.to_string();
        let cabled: BTreeSet<String> = crate::frr::interfaces(t, n).into_iter().map(|i| i.0).collect();
        let list: Vec<String> = ["ip", "netns", "exec", &ns, "ip", "-j", "addr", "show"]
            .map(String::from)
            .to_vec();
        let out = run(&list, Duration::from_secs(20), cancel);
        if !out.ok() {
            return Err(format!("Kunde inte läsa adresserna i {name}. Är nätet byggt?"));
        }
        let links: Vec<serde_json::Value> = serde_json::from_str(&out.stdout).unwrap_or_default();
        links
            .iter()
            .filter(|l| l["ifname"].as_str().is_some_and(|i| cabled.contains(i)))
            .flat_map(|l| l["addr_info"].as_array().into_iter().flatten())
            .filter_map(|a| a["local"].as_str()?.parse::<IpAddr>().ok())
            .find_map(|a| match a {
                IpAddr::V4(a) if !a.is_loopback() => Some((ns.clone(), a)),
                _ => None,
            })
            .ok_or_else(|| format!("{name} har ingen IPv4-adress på en kabel."))
    };
    let (from_ns, from_at) = address(from)?;
    let listeners: Vec<(String, String, Ipv4Addr)> = to
        .iter()
        .map(|n| address(n).map(|(ns, a)| (n.clone(), ns, a)))
        .collect::<Result<_, _>>()?;

    progress(&format!("Sänder till {} i {} s", o.group, o.seconds));
    let timeout = Duration::from_secs(u64::from(o.seconds) + LEAD + TAIL + 15);
    let (sent, outputs) = std::thread::scope(|s| {
        let waiting: Vec<_> = listeners
            .iter()
            .map(|(_, ns, at)| s.spawn(move || run(&recv_argv(ns, o, *at), timeout, cancel)))
            .collect();
        std::thread::sleep(Duration::from_secs(LEAD));
        let sent = run(&send_argv(&from_ns, o, from_at), timeout, cancel);
        let outputs: Vec<_> = waiting.into_iter().map(|h| h.join()).collect();
        (sent, outputs)
    });
    if !sent.ok() {
        return Err(format!("Sändaren misslyckades: {}", sent.stderr.trim()));
    }
    let total = count(&sent.stdout, "sent").ok_or("Sändaren gav inget svar.")?;
    let receivers = listeners
        .iter()
        .zip(outputs)
        .map(|((device, ..), out)| {
            let out = out.ok();
            let received = out.as_ref().and_then(|o| count(&o.stdout, "received"));
            let error = received.is_none().then(|| {
                let text = out.map(|o| o.stderr).unwrap_or_default();
                format!("kunde inte ta emot: {}", text.trim())
            });
            let received = received.unwrap_or(0).min(total);
            Receiver {
                device: device.clone(),
                received,
                lost: total - received,
                error,
            }
        })
        .collect();
    Ok(Report {
        from: from.into(),
        options: o.clone(),
        sent: total,
        receivers,
    })
}

#[cfg(test)]
mod tests;
