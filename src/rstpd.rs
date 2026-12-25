//! RSTP på Linuxbryggor: tjänsten `natlabb rstpd`, en per brygga, som root.
//!
//! Kärnans brygga har bara STP, så bryggan körs utan (`stp_state 0`) och
//! tillståndsmaskinen i `crate::rstp` bestämmer portarna. Spärren är en
//! nftables-tabell per switch (`bridge natlabb_rstp_<id>`): bara portar i
//! mängden `forwarding` får ta emot och skicka ramar, och BPDU:er skickas
//! aldrig vidare av bryggan. Tabellen skapas med tom mängd innan portarna
//! slås på. Portarna i mängden har en livstid ([`LEASE_SECS`]) som tjänsten
//! förnyar, så att en brygga vars tjänst dör stänger sina portar mot andra
//! switchar i stället för att bli en loop när grannarna räknar om. Kantportar
//! (datorer) ligger kvar.
//!
//! BPDU:erna läses och skickas med en `AF_PACKET`-socket per port
//! (`ETH_P_ALL` med filter på gruppadressen, eftersom bryggan tar ramen före
//! socketar för ett visst protokoll). Kärnans porttillstånd sätts också, så
//! att `bridge link` visar dem, men spärren beror inte på det.
//!
//! ```text
//! /run/natlabb/rstp/<id>/
//!     pid          tjänstens pid
//!     state.json   läget, för liveinfon
//!     log          felmeddelanden
//! ```

use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::model::{Node, NodeId, NodeKind, Topology};
use crate::mstp::{self, Engine, Instance, MstBridge, Mstp, Output};
use crate::rstp::{Bridge, BridgeConfig, PortConfig, State, mac_of};

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "rstpd";
/// Prefixet för Nätlabbs nftables-tabeller för RSTP.
pub const TABLE_PREFIX: &str = "natlabb_rstp_";
/// Mappen (som root) för tjänsternas filer.
pub const RUN_DIR: &str = "/run/natlabb/rstp";
/// Så länge en port står öppen utan att tjänsten förnyar den. Kortare än tiden
/// det tar för en granne att ge upp en tyst brygga (3 gånger hello).
pub const LEASE_SECS: u32 = 3;

static EXE: OnceLock<PathBuf> = OnceLock::new();

/// Sätter vilket `natlabb` planen startar. Bara för tester, där programmet som
/// körs är testet självt.
pub fn set_exe(path: &Path) {
    let _ = EXE.set(path.to_path_buf());
}

/// Programmet som planen startar tjänsten med, och det enda `allow` godkänner.
pub fn exe() -> String {
    let path = EXE
        .get()
        .cloned()
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| "natlabb".into());
    let path = path.to_string_lossy();
    // Kärnans tillägg när filen har bytts ut (uppgradering).
    path.strip_suffix(" (deleted)").unwrap_or(&path).to_string()
}

/// Kör switchen RSTP i den här tjänsten?
pub fn applies(n: &Node) -> bool {
    n.kind == NodeKind::Switch && n.switch.stp && n.switch.rstp
}

pub fn table_name(id: NodeId) -> String {
    format!("{TABLE_PREFIX}{id}")
}

fn dir(id: NodeId) -> String {
    format!("{RUN_DIR}/{id}")
}

/// En ports egna inställningar. 0 = standard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortArg {
    pub name: String,
    pub cost: u32,
    pub priority: u8,
}

/// Det tjänsten startas med.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub id: NodeId,
    pub bridge: String,
    pub priority: u16,
    pub forward_delay: u8,
    /// Bara portar med egen kostnad eller prioritet, i namnordning.
    pub ports: Vec<PortArg>,
    /// MSTP: regionen och instanserna. Utan den körs RSTP.
    pub mst: Option<Mstp>,
}

/// Inställningarna för switchen `n` i ritningen.
pub fn config(t: &Topology, n: &Node) -> Config {
    let mut ports = Vec::new();
    for l in t.links_of(n.id) {
        let Some((ep, peer)) = l.ends_for(n.id) else {
            continue;
        };
        if ep.iface.stp_cost.is_none() && ep.iface.stp_priority.is_none() {
            continue;
        }
        let Some(p) = t.placement(ep, peer) else { continue };
        ports.push(PortArg {
            name: p.ifname,
            cost: ep.iface.stp_cost.unwrap_or(0),
            priority: ep.iface.stp_priority.unwrap_or(128),
        });
    }
    ports.sort_by(|a, b| a.name.cmp(&b.name));
    Config {
        id: n.id,
        bridge: n.name.clone(),
        priority: n.switch.priority.unwrap_or(32768),
        forward_delay: n.switch.forward_delay.unwrap_or(15),
        ports,
        mst: n.switch.mstp.as_ref().map(canonical),
    }
}

/// Instanserna i nummerordning, som kommandot skriver dem.
fn canonical(m: &Mstp) -> Mstp {
    let mut m = m.clone();
    m.instances.sort_by_key(|i| i.id);
    for i in &mut m.instances {
        i.vlans.sort_unstable();
        i.vlans.dedup();
        i.priority.get_or_insert(32768);
    }
    m
}

fn msti_arg(i: &Instance) -> String {
    let vlans: Vec<String> = i.vlans.iter().map(u16::to_string).collect();
    format!(
        "msti={},{},{}",
        i.id,
        i.priority.unwrap_or(32768),
        vlans.join("+")
    )
}

/// Läser `mst=` och `msti=` först i `args` och ger resten (portarna).
fn parse_mst(args: &[String]) -> Option<(Option<Mstp>, &[String])> {
    let Some(head) = args.first().and_then(|a| a.strip_prefix("mst=")) else {
        return Some((None, args));
    };
    let (region, revision) = head.split_once(',')?;
    let mut m = Mstp {
        region: region.to_string(),
        revision: revision.parse().ok()?,
        instances: Vec::new(),
    };
    let mut rest = &args[1..];
    while let Some(i) = rest.first().and_then(|a| a.strip_prefix("msti=")) {
        let mut w = i.split(',');
        m.instances.push(Instance {
            id: w.next()?.parse().ok()?,
            priority: Some(w.next()?.parse().ok()?),
            vlans: w
                .next()?
                .split('+')
                .map(|v| v.parse().ok())
                .collect::<Option<_>>()?,
        });
        rest = &rest[1..];
    }
    m.errors().is_empty().then_some((Some(m), rest))
}

impl Config {
    fn args(&self) -> Vec<String> {
        let mut a = vec![
            self.id.to_string(),
            self.bridge.clone(),
            self.priority.to_string(),
            self.forward_delay.to_string(),
        ];
        if let Some(m) = &self.mst {
            a.push(format!("mst={},{}", m.region, m.revision));
            a.extend(m.instances.iter().map(msti_arg));
        }
        a.extend(
            self.ports
                .iter()
                .map(|p| format!("{},{},{}", p.name, p.cost, p.priority)),
        );
        a
    }

    /// Tolkar argumenten efter `start` eller `run`. Bara exakt den form som
    /// planen skriver godtas.
    fn parse(args: &[String]) -> Option<Config> {
        let [id, bridge, priority, delay, rest @ ..] = args else {
            return None;
        };
        let (mst, ports) = parse_mst(rest)?;
        let c = Config {
            id: id.parse().ok()?,
            bridge: bridge.clone(),
            priority: priority.parse().ok()?,
            forward_delay: delay.parse().ok()?,
            ports: ports
                .iter()
                .map(|p| {
                    let mut w = p.split(',');
                    Some(PortArg {
                        name: w.next()?.to_string(),
                        cost: w.next()?.parse().ok()?,
                        priority: w.next()?.parse().ok()?,
                    })
                })
                .collect::<Option<_>>()?,
            mst: mst.as_ref().map(canonical),
        };
        let ok = c.args() == args
            && name_ok(&c.bridge)
            && c.priority.is_multiple_of(crate::stp::PRIORITY_STEP)
            && c.priority <= crate::stp::PRIORITY_MAX
            && crate::stp::FORWARD_DELAY.contains(&c.forward_delay)
            && c.ports
                .iter()
                .all(|p| name_ok(&p.name) && p.cost <= 65535 && p.priority <= crate::stp::PORT_PRIORITY_MAX);
        ok.then_some(c)
    }
}

fn name_ok(s: &str) -> bool {
    crate::dot1x::iface_ok(s)
}

fn command(action: &str, args: Vec<String>) -> Vec<String> {
    let mut v = vec![exe(), COMMAND.to_string(), action.to_string()];
    v.extend(args);
    v
}

/// argv som startar tjänsten (den återvänder när tjänsten är igång).
pub fn start_argv(c: &Config) -> Vec<String> {
    command("start", c.args())
}

/// argv som stoppar tjänsten och tar bort dess filer.
pub fn stop_argv(id: NodeId) -> Vec<String> {
    command("stop", vec![id.to_string()])
}

/// argv som slår på MST på en brygga, innan den har portar.
pub fn mst_argv(bridge: &str) -> Vec<String> {
    command("mst", vec![bridge.to_string()])
}

/// argv som skriver ut läget.
pub fn show_argv(id: NodeId) -> Vec<String> {
    command("show", vec![id.to_string()])
}

/// Är argumenten efter `natlabb rstpd` några som planen eller liveinfon ger?
pub fn args_ok(args: &[String]) -> bool {
    match args.split_first() {
        Some((a, rest)) if a == "start" => Config::parse(rest).is_some(),
        Some((a, [bridge])) if a == "mst" => name_ok(bridge),
        Some((a, [id])) if a == "stop" || a == "show" => {
            id.parse::<u32>().is_ok_and(|n| n.to_string() == *id)
        }
        _ => false,
    }
}

/// Regelverket som spärrar bryggans portar, med tom mängd (allt stängt).
pub fn script(id: NodeId, bridge: &str) -> String {
    let t = table_name(id);
    let out = format!("    meta obrname \"{bridge}\" oifname != @forwarding drop\n");
    format!(
        "add table bridge {t}\n\
         delete table bridge {t}\n\
         table bridge {t} {{\n\
         \x20 set forwarding {{\n\
         \x20   type ifname\n\
         \x20   flags timeout\n\
         \x20 }}\n\
         \x20 chain prerouting {{\n\
         \x20   type filter hook prerouting priority -400; policy accept;\n\
         \x20   meta ibrname \"{bridge}\" ether daddr 01:80:c2:00:00:00 drop\n\
         \x20   meta ibrname \"{bridge}\" iifname != @forwarding drop\n\
         \x20 }}\n\
         \x20 chain forward {{\n\
         \x20   type filter hook forward priority -400; policy accept;\n\
         {out}\
         \x20 }}\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority -400; policy accept;\n\
         {out}\
         \x20 }}\n\
         }}\n"
    )
}

/// Är `text` exakt ett regelverk från [`script`]?
pub fn script_ok(text: &str) -> bool {
    let parsed = || {
        let id: u32 = text
            .lines()
            .next()?
            .strip_prefix("add table bridge ")?
            .strip_prefix(TABLE_PREFIX)?
            .parse()
            .ok()?;
        let bridge = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("meta ibrname \""))?
            .split_once('"')?
            .0;
        (name_ok(bridge) && script(id, bridge) == text).then_some(())
    };
    parsed().is_some()
}

/// Huvudprogrammet för `natlabb rstpd ARGUMENT`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let Some((action, rest)) = args.split_first() else {
        bail!("rstpd tar start, run, stop eller show");
    };
    match (action.as_str(), rest) {
        ("mst", [bridge]) if name_ok(bridge) => {
            let index = sys(bridge, "ifindex")
                .and_then(|s| s.parse().ok())
                .with_context(|| format!("bryggan {bridge} finns inte"))?;
            mstp::enable(index)
                .with_context(|| format!("MST gick inte att slå på för {bridge} (kräver Linux 5.18)"))
        }
        ("start", _) => start(&Config::parse(rest).context("ogiltiga argument")?),
        ("run", _) => run(&Config::parse(rest).context("ogiltiga argument")?),
        ("stop", [id]) => {
            stop(id.parse().context("ogiltigt id")?);
            Ok(())
        }
        ("show", [id]) => {
            let id: u32 = id.parse().context("ogiltigt id")?;
            let text = std::fs::read_to_string(format!("{}/state.json", dir(id)))?;
            println!("{}", text.trim_end());
            if running(id).is_none() {
                bail!("RSTP-tjänsten kör inte");
            }
            Ok(())
        }
        _ => bail!("rstpd tar start, run, stop eller show"),
    }
}

/// Tjänstens pid, om den lever och verkligen är den.
fn running(id: NodeId) -> Option<i32> {
    let pid: i32 = std::fs::read_to_string(format!("{}/pid", dir(id)))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let line = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut args = line.split(|b| *b == 0).skip(1);
    (args.next() == Some(COMMAND.as_bytes())
        && args.next() == Some(b"run")
        && args.next() == Some(id.to_string().as_bytes()))
    .then_some(pid)
}

fn stop(id: NodeId) {
    if let Some(pid) = running(id) {
        // SAFETY: inga pekare; pid-numret har kontrollerats mot kommandoraden.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..100 {
            if running(id).is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let _ = std::fs::remove_dir_all(dir(id));
    let _ = std::fs::remove_dir(RUN_DIR);
    let _ = std::fs::remove_dir(crate::portsecurity::RUN_PARENT);
}

fn start(c: &Config) -> anyhow::Result<()> {
    stop(c.id);
    let d = dir(c.id);
    std::fs::create_dir_all(&d).with_context(|| format!("kunde inte skapa {d}"))?;
    let log = std::fs::File::create(format!("{d}/log"))?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg(COMMAND)
        .arg("run")
        .args(c.args())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log);
    // SAFETY: setsid är säker att anropa mellan fork och exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("kunde inte starta RSTP-tjänsten")?;
    let state = format!("{d}/state.json");
    for _ in 0..500 {
        if Path::new(&state).exists() {
            return Ok(());
        }
        if child.try_wait()?.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    bail!(
        "RSTP-tjänsten för {} startade inte: {}",
        c.bridge,
        std::fs::read_to_string(format!("{d}/log")).unwrap_or_default()
    )
}

// ------------------------------------------------------------ tjänsten

fn sys(dev: &str, file: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/{file}"))
        .ok()
        .map(|s| s.trim().to_string())
}

fn mac_address(dev: &str) -> Option<[u8; 6]> {
    let s = sys(dev, "address")?;
    let mut m = [0u8; 6];
    let mut w = s.split(':');
    for b in &mut m {
        *b = u8::from_str_radix(w.next()?, 16).ok()?;
    }
    Some(m)
}

fn mac_text(m: [u8; 6]) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

/// Standardkostnaden enligt 802.1D-2004 efter hastigheten (10 Gbit/s = 2000).
fn default_cost(dev: &str) -> u32 {
    sys(dev, "speed")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|s| *s > 0)
        .map_or(2000, |mbit| (20_000_000 / mbit).clamp(1, 200_000_000) as u32)
}

/// En socket som bara får porten `index`s BPDU:er.
fn socket(index: u32) -> std::io::Result<OwnedFd> {
    let proto = (libc::ETH_P_ALL as u16).to_be();
    // SAFETY: vanliga socket-anrop; strukturerna lever under anropen och
    // längderna är deras storlekar.
    unsafe {
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let stmt = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        // Mottagaren 01:80:c2:00:00:00, annars inget.
        let mut code = [
            stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
            stmt(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0x0180_c200, 0, 3),
            stmt(libc::BPF_LD | libc::BPF_H | libc::BPF_ABS, 4, 0, 0),
            stmt(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 0, 1),
            stmt(libc::BPF_RET | libc::BPF_K, 0xffff, 0, 0),
            stmt(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
        ];
        let prog = libc::sock_fprog {
            len: code.len() as u16,
            filter: code.as_mut_ptr(),
        };
        let size = std::mem::size_of_val(&prog) as libc::socklen_t;
        if libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const prog).cast(),
            size,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = proto;
        addr.sll_ifindex = index as i32;
        if libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of_val(&addr) as libc::socklen_t,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fd)
    }
}

/// Nästa mottagna ram (inte våra egna utgående).
fn receive(fd: &OwnedFd, buf: &mut [u8]) -> Option<usize> {
    loop {
        // SAFETY: bufferten och adressen är giltiga med angivna längder.
        let (n, kind) = unsafe {
            let mut addr: libc::sockaddr_ll = std::mem::zeroed();
            let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
            let n = libc::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&raw mut addr).cast(),
                &raw mut len,
            );
            (n, addr.sll_pkttype)
        };
        if n < 0 {
            return None;
        }
        if kind != libc::PACKET_OUTGOING {
            return Some(n as usize);
        }
    }
}

/// En bryggport i tjänsten.
struct Port {
    name: String,
    index: u32,
    socket: Option<OwnedFd>,
    mac: [u8; 6],
    carrier_changes: u64,
}

struct Daemon {
    cfg: Config,
    bridge: Engine,
    /// Index i samma ordning som i maskinen.
    ports: Vec<Port>,
    /// Innehållet i mängden (port, kantport) och när det skrevs.
    set: Vec<(String, bool)>,
    set_at: Instant,
    state: String,
    /// MSTP: (portens index, instans, tillstånd) som kärnan har fått.
    mst_states: Vec<(u32, u16, State)>,
}

impl Daemon {
    fn port_config(&self, name: &str, number: u16) -> PortConfig {
        let own = self.cfg.ports.iter().find(|p| p.name == name);
        PortConfig {
            number,
            priority: own.map_or(128, |p| p.priority),
            cost: own
                .map(|p| p.cost)
                .filter(|c| *c > 0)
                .unwrap_or_else(|| default_cost(name)),
        }
    }

    /// Läser vilka portar bryggan har och om de har länk.
    fn scan(&mut self) {
        if let Some(mac) = mac_address(&self.cfg.bridge) {
            self.bridge.set_mac(mac);
        }
        let mut names: Vec<String> = std::fs::read_dir(format!("/sys/class/net/{}/brif", self.cfg.bridge))
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            // Namnet skrivs i nft-skriptet. En främmande port med ett udda
            // namn förblir stängd.
            .filter(|n| name_ok(n))
            .collect();
        names.sort();
        for name in &names {
            if !self.ports.iter().any(|p| &p.name == name) && self.ports.len() < 4095 {
                let cfg = self.port_config(name, self.ports.len() as u16 + 1);
                self.bridge.add_port(cfg);
                self.ports.push(Port {
                    name: name.clone(),
                    index: 0,
                    socket: None,
                    mac: [0; 6],
                    carrier_changes: 0,
                });
            }
        }
        for i in 0..self.ports.len() {
            let p = &mut self.ports[i];
            let member = names.contains(&p.name);
            let index = sys(&p.name, "ifindex")
                .and_then(|s| s.parse().ok())
                .filter(|_| member)
                .unwrap_or(0);
            // Ett nytt kort med samma namn: ny socket.
            if index != p.index {
                p.index = index;
                p.socket = None;
                self.bridge.set_link(i, false);
            }
            let p = &mut self.ports[i];
            if index != 0 && p.socket.is_none() {
                match socket(index) {
                    Ok(s) => p.socket = Some(s),
                    Err(e) => eprintln!("{}: {e}", p.name),
                }
                p.mac = mac_address(&p.name).unwrap_or_default();
            }
            let changes = sys(&p.name, "carrier_changes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            // En länk som gått ner och upp mellan två avläsningar.
            if changes != p.carrier_changes {
                p.carrier_changes = changes;
                self.bridge.set_link(i, false);
            }
            let up =
                self.ports[i].socket.is_some() && sys(&self.ports[i].name, "carrier").as_deref() == Some("1");
            self.bridge.set_link(i, up);
        }
    }

    /// Väntar på BPDU:er och lämnar dem till maskinen.
    fn wait(&mut self, timeout: Duration) {
        let mut fds: Vec<libc::pollfd> = self
            .ports
            .iter()
            .map(|p| libc::pollfd {
                fd: p.socket.as_ref().map_or(-1, |s| s.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: vektorn lever under anropet och längden stämmer.
        unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as libc::nfds_t,
                timeout.as_millis() as i32,
            )
        };
        let mut buf = [0u8; 1600];
        for (i, f) in fds.iter().enumerate() {
            if f.revents == 0 {
                continue;
            }
            // Högst så här många per varv, så att en flod inte stannar tjänsten.
            for _ in 0..16 {
                let Some(n) = self.ports[i].socket.as_ref().and_then(|s| receive(s, &mut buf)) else {
                    break;
                };
                self.bridge.receive_frame(i, &buf[..n]);
            }
        }
    }

    /// Ställer om portarna och sedan skickas BPDU:erna.
    fn apply(&mut self) {
        let want: Vec<(String, bool)> = (0..self.ports.len())
            .filter(|i| self.bridge.forwarding(*i))
            .map(|i| (self.ports[i].name.clone(), self.bridge.cist().is_edge(i)))
            .collect();
        let renew = self.set_at.elapsed() >= Duration::from_secs(1);
        let changed = want != self.set;
        // MSTP: kärnans tillstånd per instans innan spärren öppnas.
        self.apply_mst(renew);
        if changed || renew {
            let table = table_name(self.cfg.id);
            let mut s = format!("flush set bridge {table} forwarding\n");
            if !want.is_empty() {
                let elements: Vec<String> = want
                    .iter()
                    .map(|(name, edge)| {
                        if *edge {
                            format!("\"{name}\" timeout 1d")
                        } else {
                            format!("\"{name}\" timeout {LEASE_SECS}s")
                        }
                    })
                    .collect();
                s.push_str(&format!(
                    "add element bridge {table} forwarding {{ {} }}\n",
                    elements.join(", ")
                ));
            }
            // Tabellen kan ha tagits bort utifrån: skapa den igen.
            let ok = nft(&s) || nft(&(script(self.cfg.id, &self.cfg.bridge) + &s));
            if ok {
                self.set = want;
                self.set_at = Instant::now();
            }
        }
        // Bara när något ändrats eller en gång i sekunden, så att ett tillstånd
        // kärnan inte vill ha inte ger ett nytt program varje varv.
        let kernel = match &self.bridge {
            Engine::Rstp(_) if changed || renew => self.ports.len(),
            _ => 0,
        };
        for (i, p) in self.ports.iter().enumerate().take(kernel) {
            // Kärnans nummer: 1 lyssnar, 2 lär sig, 3 vidarebefordrar. Utan
            // kärnans STP gör den genast om 4 (spärrar) till 3, så en spärrad
            // port får stå som lyssnande, vilket inte heller släpper något.
            let n = match self.bridge.cist().state(i) {
                State::Discarding => "1",
                State::Learning => "2",
                State::Forwarding => "3",
            };
            // Kärnan ändrar själv tillstånden när länkar kommer och går, så
            // det avlästa jämförs. En port utan länk går inte att ställa.
            if p.index != 0
                && sys(&p.name, "carrier").as_deref() == Some("1")
                && sys(&p.name, "brport/state").is_some_and(|s| s != n)
            {
                let _ = Command::new("bridge")
                    .args(["link", "set", "dev", &p.name, "state", n])
                    .stderr(Stdio::null())
                    .status();
            }
        }
        for o in self.bridge.take_output() {
            match o {
                Output::Flush(i) => {
                    let _ =
                        std::fs::write(format!("/sys/class/net/{}/brport/flush", self.ports[i].name), "1");
                }
                Output::Send(i, frame) => {
                    let p = &self.ports[i];
                    if let Some(s) = &p.socket {
                        let f = frame.bytes(p.mac);
                        // SAFETY: bufferten lever under anropet. En full kö
                        // eller död länk tappar ramen, som på ett riktigt nät.
                        unsafe { libc::send(s.as_raw_fd(), f.as_ptr().cast(), f.len(), 0) };
                    }
                }
            }
        }
    }

    /// Mappar VLAN:en till instanserna och sätter portarnas tillstånd när de
    /// har ändrats (och en gång i sekunden).
    fn apply_mst(&mut self, renew: bool) {
        let Engine::Mst(b) = &self.bridge else { return };
        let mut states = Vec::new();
        for (i, p) in self.ports.iter().enumerate() {
            if p.index != 0 {
                states.extend(
                    std::iter::once(0)
                        .chain(b.instances())
                        .map(|m| (p.index, m, b.state(i, m))),
                );
            }
        }
        if states == self.mst_states && !renew {
            return;
        }
        if let (Some(m), Some(bridge)) = (
            &self.cfg.mst,
            sys(&self.cfg.bridge, "ifindex").and_then(|s| s.parse().ok()),
        ) {
            for i in &m.instances {
                for v in &i.vlans {
                    // Fel när ingen port har VLAN:et, vilket inte gör något.
                    let _ = mstp::map_vlan(bridge, *v, i.id);
                }
            }
        }
        for (port, msti, state) in &states {
            // En port utan länk går inte att ställa; den spärras ändå.
            let _ = mstp::set_state(*port, *msti, *state);
        }
        self.mst_states = states;
    }

    fn state_json(&self) -> String {
        let ports: Vec<_> = (0..self.ports.len())
            .filter(|i| self.ports[*i].index != 0)
            .map(|i| {
                let cist = self.bridge.cist();
                let state = match cist.role(i) {
                    crate::rstp::Role::Disabled => "disabled",
                    _ => cist.state(i).name(),
                };
                serde_json::json!({
                    "name": self.ports[i].name,
                    "role": cist.role(i).name(),
                    "state": state,
                    "edge": cist.is_edge(i),
                    "stp": cist.is_stp(i),
                })
            })
            .collect();
        let cist = self.bridge.cist();
        let mut v = serde_json::json!({
            "rstpd": self.cfg.bridge,
            "root": mac_text(mac_of(cist.root_id())),
            "is_root": cist.is_root(),
            "ports": ports,
        });
        if let Engine::Mst(b) = &self.bridge {
            let instances: Vec<_> = b
                .instances()
                .into_iter()
                .filter_map(|m| {
                    let (root, is_root) = b.msti_root(m)?;
                    let ports: Vec<_> = (0..self.ports.len())
                        .filter(|i| self.ports[*i].index != 0)
                        .map(|i| {
                            serde_json::json!({
                                "name": self.ports[i].name,
                                "role": b.role_name(i, m),
                                "state": b.state(i, m).name(),
                                "boundary": b.is_boundary(i),
                            })
                        })
                        .collect();
                    Some(serde_json::json!({
                        "id": m,
                        "root": mac_text(mac_of(root)),
                        "is_root": is_root,
                        "ports": ports,
                    }))
                })
                .collect();
            v["mst"] = instances.into();
        }
        v.to_string()
    }

    fn write_state(&mut self) {
        let s = self.state_json();
        if s != self.state {
            let d = dir(self.cfg.id);
            let tmp = format!("{d}/state.tmp");
            if std::fs::write(&tmp, &s).is_ok() && std::fs::rename(&tmp, format!("{d}/state.json")).is_ok() {
                self.state = s;
            }
        }
    }
}

fn nft(script: &str) -> bool {
    let child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    child.wait().is_ok_and(|s| s.success())
}

/// Tjänsten. Går tills den dödas eller bryggan försvinner.
fn run(c: &Config) -> anyhow::Result<()> {
    let mac = mac_address(&c.bridge).with_context(|| format!("bryggan {} finns inte", c.bridge))?;
    std::fs::write(format!("{}/pid", dir(c.id)), std::process::id().to_string())?;
    if !nft(&script(c.id, &c.bridge)) {
        bail!("nftables-tabellen gick inte att skapa");
    }
    let max_age = (2 * (u16::from(c.forward_delay) - 1)).min(20);
    let cfg = BridgeConfig {
        mac,
        priority: c.priority,
        hello: 2,
        max_age,
        forward_delay: u16::from(c.forward_delay),
        force_stp: false,
    };
    let mut d = Daemon {
        bridge: match &c.mst {
            Some(m) => Engine::Mst(Box::new(MstBridge::new(cfg, m))),
            None => Engine::Rstp(Box::new(Bridge::new(cfg))),
        },
        cfg: c.clone(),
        ports: Vec::new(),
        set: Vec::new(),
        set_at: Instant::now(),
        state: String::new(),
        mst_states: Vec::new(),
    };
    let mut second = Instant::now();
    loop {
        if !Path::new("/sys/class/net").join(&c.bridge).exists() {
            return Ok(());
        }
        d.scan();
        d.apply();
        d.write_state();
        d.wait(Duration::from_millis(100));
        // Har tjänsten legat efter räknas högst några sekunder i kapp.
        if second.elapsed() > Duration::from_secs(5) {
            second = Instant::now() - Duration::from_secs(1);
        }
        while second.elapsed() >= Duration::from_secs(1) {
            second += Duration::from_secs(1);
            d.bridge.tick();
        }
    }
}

/// Läget från [`show_argv`], för liveinfon.
pub fn parse_state(json: &str) -> Option<crate::stp::Bridge> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.get("rstpd")?;
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    Some(crate::stp::Bridge {
        root: text(&v["root"]),
        is_root: v["is_root"].as_bool().unwrap_or(false),
        ports: v["ports"]
            .as_array()?
            .iter()
            .map(|p| crate::stp::Port {
                name: text(&p["name"]),
                state: text(&p["state"]),
            })
            .collect(),
    })
}

/// En instans läge ur [`show_argv`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MstiState {
    pub id: u16,
    pub root: String,
    pub is_root: bool,
    /// (port, roll, tillstånd) med kärnans portnamn.
    pub ports: Vec<(String, String, String)>,
}

/// Instanserna i MSTP, tom för RSTP och annat.
pub fn parse_instances(json: &str) -> Vec<MstiState> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    v["mst"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| {
            Some(MstiState {
                id: i["id"].as_u64()?.try_into().ok()?,
                root: text(&i["root"]),
                is_root: i["is_root"].as_bool().unwrap_or(false),
                ports: i["ports"]
                    .as_array()?
                    .iter()
                    .map(|p| (text(&p["name"]), text(&p["role"]), text(&p["state"])))
                    .collect(),
            })
        })
        .collect()
}

/// Portarnas roller ur [`show_argv`] (för tester).
pub fn parse_roles(json: &str) -> BTreeMap<String, String> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    v["ports"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p["name"].as_str()?.to_string(), p["role"].as_str()?.to_string())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            id: 3,
            bridge: "sw1".into(),
            priority: 4096,
            forward_delay: 4,
            ports: vec![PortArg {
                name: "v-a".into(),
                cost: 10,
                priority: 64,
            }],
            mst: None,
        }
    }

    #[test]
    fn bara_exakta_argument() {
        let argv = start_argv(&cfg());
        assert_eq!(argv[1..].join(" "), "rstpd start 3 sw1 4096 4 v-a,10,64");
        let ok = |s: &str| args_ok(&s.split(' ').map(String::from).collect::<Vec<_>>());
        assert!(ok("start 3 sw1 4096 4 v-a,10,64"));
        assert!(ok("stop 3") && ok("show 3"));
        for bad in [
            "run 3 sw1 4096 4",
            "start 3 sw1 4097 4",
            "start 3 sw1 4096 3",
            "start 03 sw1 4096 4",
            "start 3 -x 4096 4",
            "start 3 a;b 4096 4",
            "start 3 sw1 4096 4 v-a,10",
            "start 3 sw1 4096 4 v-a,10,64,1",
            "stop ../3",
            "stop 3 4",
            "show",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn mstp_argumenten() {
        let mut c = cfg();
        c.mst = Some(Mstp {
            region: "lab".into(),
            revision: 1,
            instances: vec![Instance {
                id: 1,
                vlans: vec![10, 20],
                priority: Some(4096),
            }],
        });
        let argv = start_argv(&c);
        assert_eq!(
            argv[1..].join(" "),
            "rstpd start 3 sw1 4096 4 mst=lab,1 msti=1,4096,10+20 v-a,10,64"
        );
        assert!(args_ok(&argv[2..]) && args_ok(&mst_argv("sw1")[2..]));
        let ok = |s: &str| args_ok(&s.split(' ').map(String::from).collect::<Vec<_>>());
        for bad in [
            "start 3 sw1 4096 4 mst=a;b,1",
            "start 3 sw1 4096 4 mst=lab,1 msti=1,4097,10",
            "start 3 sw1 4096 4 mst=lab,1 msti=1,4096,20+10",
            "start 3 sw1 4096 4 mst=lab,1 msti=1,4096,10 msti=2,4096,10",
            "start 3 sw1 4096 4 msti=1,4096,10",
            "mst -x",
            "mst a b",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn regelverket_kanns_igen() {
        let s = script(3, "sw1");
        assert!(script_ok(&s), "{s}");
        assert!(!script_ok(&s.replace("@forwarding drop", "@forwarding accept")));
        assert!(!script_ok(&(s + "add table ip filter\n")));
        assert!(!script_ok(&script(3, "a\"b")));
    }

    #[test]
    fn laser_laget() {
        let j = r#"{"rstpd":"sw1","root":"02:00:00:00:00:01","is_root":false,"ports":[{"name":"v-a","role":"alternate","state":"discarding"}]}"#;
        let b = parse_state(j).unwrap();
        assert!(!b.is_root && crate::stp::is_blocked(&b.ports[0].state));
        assert_eq!(parse_roles(j)["v-a"], "alternate");
        assert!(parse_state("{}").is_none() && parse_state("skräp").is_none());
    }
}
