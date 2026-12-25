//! LLDP (IEEE 802.1AB) med programmet `lldpd`, ett per nod i nodens
//! namnrymd (switchar i datorns egen, begränsade till sina egna portar).
//! `natlabb lldp` startar och stoppar dem och skriver ut grannarna:
//!
//! ```text
//! /run/natlabb/lldp/<id>/
//!     lldpd.conf   nodens namn och korta sändtider
//!     sock         lldpd:s egen socket (för lldpcli)
//!     pid          "pid starttid" för lldpd
//!     log          lldpd:s meddelanden
//! ```
//!
//! Grannarna jämförs sedan med ritningens kablar, se [`compare`].

use std::collections::BTreeSet;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, bail};

use crate::model::{Node, NodeId, NodeKind, Topology};

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "lldp";
/// Mappen (som root) för tjänsternas filer.
pub const RUN_DIR: &str = "/run/natlabb/lldp";
/// Mappen lldpd stänger in sig i (inbyggd i programmet).
const CHROOT: &str = "/run/lldpd";

/// Kan noden köra LLDP?
pub fn supported(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container
    ) || kind.is_switch()
}

/// Kör noden LLDP?
pub fn applies(n: &Node) -> bool {
    n.lldp && supported(n.kind)
}

/// Det `lldpd` startas med.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub id: NodeId,
    pub name: String,
    /// Namnrymden, `None` för datorns egen.
    pub ns: Option<String>,
    /// Gränssnitten som lyssnar, i namnordning.
    pub ifaces: Vec<String>,
}

/// Nodens portar med kabel, i kärnan.
pub fn interfaces(t: &Topology, n: &Node) -> Vec<String> {
    let mut v: Vec<String> = t
        .links_of(n.id)
        .filter(|l| !l.is_radio())
        .filter_map(|l| {
            let (ep, peer) = l.ends_for(n.id)?;
            t.placement(ep, peer)
        })
        .filter(|p| p.ns.as_deref() == n.netns())
        .map(|p| p.ifname)
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Inställningarna för noden, om den ska köra `lldpd`.
pub fn config(t: &Topology, n: &Node) -> Option<Config> {
    if !applies(n) {
        return None;
    }
    let ifaces = interfaces(t, n);
    (!ifaces.is_empty()).then(|| Config {
        id: n.id,
        name: n.name.clone(),
        ns: n.netns().map(String::from),
        ifaces,
    })
}

impl Config {
    fn args(&self) -> Vec<String> {
        vec![
            self.id.to_string(),
            self.name.clone(),
            self.ns.clone().unwrap_or_else(|| "-".into()),
            self.ifaces.join(","),
        ]
    }

    /// Bara exakt den form som planen skriver godtas.
    fn parse(args: &[String]) -> Option<Config> {
        let [id, name, ns, ifaces] = args else {
            return None;
        };
        let c = Config {
            id: id.parse().ok()?,
            name: name.clone(),
            ns: (ns != "-").then(|| ns.clone()),
            ifaces: ifaces.split(',').map(String::from).collect(),
        };
        let ok = c.args() == args
            && name_ok(&c.name)
            && c.ns.as_deref().is_none_or(|n| name_ok(n) && n == c.name)
            && c.ifaces.iter().all(|i| name_ok(i));
        ok.then_some(c)
    }

    /// Kommandona som `lldpd` kör när den startar.
    fn conf(&self) -> String {
        format!(
            "configure system hostname {}\n\
             configure system description \"Natlabb\"\n\
             configure lldp portidsubtype ifname\n\
             configure lldp tx-interval 5\n\
             configure lldp tx-hold 4\n",
            self.name
        )
    }
}

fn name_ok(s: &str) -> bool {
    crate::dot1x::iface_ok(s)
}

fn dir(id: NodeId) -> String {
    format!("{RUN_DIR}/{id}")
}

fn command(action: &str, args: Vec<String>) -> Vec<String> {
    let mut v = vec![crate::rstpd::exe(), COMMAND.to_string(), action.to_string()];
    v.extend(args);
    v
}

pub fn start_argv(c: &Config) -> Vec<String> {
    command("start", c.args())
}

pub fn stop_argv(id: NodeId) -> Vec<String> {
    command("stop", vec![id.to_string()])
}

/// argv som skriver ut grannarna (JSON från `lldpcli`).
pub fn show_argv(id: NodeId) -> Vec<String> {
    command("show", vec![id.to_string()])
}

/// Är argumenten efter `natlabb lldp` några som planen eller liveinfon ger?
pub fn args_ok(args: &[String]) -> bool {
    match args.split_first() {
        Some((a, rest)) if a == "start" => Config::parse(rest).is_some(),
        Some((a, [id])) if a == "stop" || a == "show" => {
            id.parse::<u32>().is_ok_and(|n| n.to_string() == *id)
        }
        _ => false,
    }
}

/// Huvudprogrammet för `natlabb lldp ARGUMENT`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let Some((action, rest)) = args.split_first() else {
        bail!("lldp tar start, stop eller show");
    };
    match (action.as_str(), rest) {
        ("start", _) => start(&Config::parse(rest).context("ogiltiga argument")?),
        ("stop", [id]) => {
            stop(id.parse().context("ogiltigt id")?);
            Ok(())
        }
        ("show", [id]) => {
            let id: u32 = id.parse().context("ogiltigt id")?;
            if running(id).is_none() {
                bail!("lldpd kör inte");
            }
            let out = Command::new("lldpcli")
                .args([
                    "-u",
                    &format!("{}/sock", dir(id)),
                    "-f",
                    "json",
                    "show",
                    "neighbors",
                ])
                .output()
                .context("kunde inte köra lldpcli")?;
            if !out.status.success() {
                bail!("lldpcli: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            println!("{}", String::from_utf8_lossy(&out.stdout).trim_end());
            Ok(())
        }
        _ => bail!("lldp tar start, stop eller show"),
    }
}

/// Processens starttid ur `/proc`, så att ett återanvänt pid inte dödas.
fn start_time(pid: i32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)
        .map(String::from)
}

/// `lldpd`:s pid, om den lever och verkligen är den.
fn running(id: NodeId) -> Option<i32> {
    let text = std::fs::read_to_string(format!("{}/pid", dir(id))).ok()?;
    let (pid, since) = text.trim().split_once(' ')?;
    let pid: i32 = pid.parse().ok()?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // En död process som ingen har hämtat räknas inte.
    let state = stat.rsplit_once(')')?.1.split_whitespace().next()?;
    (state != "Z" && start_time(pid)? == since).then_some(pid)
}

fn stop(id: NodeId) {
    if let Some(pid) = running(id) {
        // SAFETY: inga pekare; pid-numret har kontrollerats mot starttiden.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..200 {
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
    std::fs::create_dir_all(CHROOT).with_context(|| format!("kunde inte skapa {CHROOT}"))?;
    let conf = format!("{d}/lldpd.conf");
    std::fs::write(&conf, c.conf())?;
    let log = std::fs::File::create(format!("{d}/log"))?;
    let sock = format!("{d}/sock");
    let mut cmd = match &c.ns {
        Some(ns) => {
            let mut cmd = Command::new("ip");
            cmd.args(["netns", "exec", ns, "lldpd"]);
            cmd
        }
        None => Command::new("lldpd"),
    };
    // `-d`: stanna i förgrunden och skriv ingen pid-fil, så att datorns egen
    // lldpd inte påverkas.
    cmd.args(["-d", "-u", &sock, "-O", &conf, "-I", &c.ifaces.join(",")])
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
    let mut child = cmd.spawn().context("kunde inte starta lldpd")?;
    let pid = child.id() as i32;
    let since = start_time(pid).context("lldpd försvann direkt")?;
    std::fs::write(format!("{d}/pid"), format!("{pid} {since}"))?;
    for _ in 0..500 {
        let ready = Command::new("lldpcli")
            .args(["-u", &sock, "show", "configuration"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ready {
            return Ok(());
        }
        if child.try_wait()?.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    bail!(
        "lldpd för {} startade inte: {}",
        c.name,
        std::fs::read_to_string(format!("{d}/log")).unwrap_or_default()
    )
}

// ------------------------------------------------------------ grannarna

/// En granne som en port har hört.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Neighbor {
    /// Den egna porten.
    pub local: String,
    /// Grannens systemnamn (eller adress när den inte säger något).
    pub name: String,
    /// Grannens port.
    pub port: String,
}

/// Tolkar `lldpcli -f json show neighbors`. `None` för annat än det.
pub fn parse_neighbors(json: &str) -> Option<Vec<Neighbor>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let lldp = v.get("lldp")?;
    // Ett enda gränssnitt ger ett objekt, flera en lista av objekt.
    let entries: Vec<&serde_json::Value> = match lldp.get("interface") {
        Some(serde_json::Value::Array(a)) => a.iter().collect(),
        Some(o) => vec![o],
        None => Vec::new(),
    };
    let mut out = Vec::new();
    for (local, info) in entries.iter().filter_map(|e| e.as_object()).flatten() {
        let port = info["port"]["id"]["value"].as_str().unwrap_or_default();
        let chassis = &info["chassis"];
        let name = match chassis.get("id") {
            // Utan systemnamn ligger id direkt under chassis.
            Some(id) => id["value"].as_str(),
            None => chassis
                .as_object()
                .and_then(|o| o.keys().next().map(String::as_str)),
        };
        out.push(Neighbor {
            local: local.clone(),
            name: name.unwrap_or_default().to_string(),
            port: port.to_string(),
        });
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// En avvikelse mellan ritningen och det noden har hört.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Deviation {
    /// Kabeln finns i ritningen men grannen hörs inte.
    Missing {
        local: String,
        name: String,
        port: String,
    },
    /// En granne som ritningen inte har på den porten.
    Unexpected(Neighbor),
    /// Rätt granne, men på en annan av dess portar.
    WrongPort {
        local: String,
        name: String,
        port: String,
        expected: String,
    },
}

impl Deviation {
    pub fn text(&self) -> String {
        match self {
            Deviation::Missing { local, name, port } => {
                format!("Saknad: {name} port {port} borde höras på {local}.")
            }
            Deviation::Unexpected(n) => format!(
                "Oväntad: {} port {} hörs på {}, men ritningen har ingen sådan kabel.",
                n.name, n.port, n.local
            ),
            Deviation::WrongPort {
                local,
                name,
                port,
                expected,
            } => format!("Fel port: på {local} hörs {name} port {port}, ritningen säger {expected}."),
        }
    }
}

/// Grannarna som ritningen säger att noden ska höra: kablarna till andra
/// noder som också kör LLDP.
pub fn expected(t: &Topology, id: NodeId) -> Vec<Neighbor> {
    let Some(n) = t.node(id).filter(|n| applies(n)) else {
        return Vec::new();
    };
    let mut out: Vec<Neighbor> = t
        .links_of(n.id)
        .filter(|l| !l.is_radio())
        .filter_map(|l| {
            let (ep, peer) = l.ends_for(n.id)?;
            let other = t.node(peer.node).filter(|o| applies(o))?;
            if !ep.iface.up || !peer.iface.up {
                return None;
            }
            Some(Neighbor {
                local: t.placement(ep, peer)?.ifname,
                name: other.name.clone(),
                port: t.placement(peer, ep)?.ifname,
            })
        })
        .collect();
    out.sort();
    out
}

/// Avvikelserna för noden. `own_host` är datorns eget namn: kör datorn själv
/// `lldpd` hörs den på switcharnas portar, vilket inte är ett fel i labbet.
pub fn compare(t: &Topology, id: NodeId, seen: &[Neighbor], own_host: &str) -> Vec<Deviation> {
    let want = expected(t, id);
    let mut used: BTreeSet<usize> = BTreeSet::new();
    let mut out = Vec::new();
    for w in &want {
        let exact = seen.iter().position(|s| s == w);
        if let Some(i) = exact {
            used.insert(i);
        } else if let Some(i) = seen.iter().position(|s| s.local == w.local && s.name == w.name) {
            used.insert(i);
            out.push(Deviation::WrongPort {
                local: w.local.clone(),
                name: w.name.clone(),
                port: seen[i].port.clone(),
                expected: w.port.clone(),
            });
        } else {
            out.push(Deviation::Missing {
                local: w.local.clone(),
                name: w.name.clone(),
                port: w.port.clone(),
            });
        }
    }
    let is_own = |name: &str| name == own_host && !t.nodes.iter().any(|n| n.name == name);
    for (i, s) in seen.iter().enumerate() {
        if !used.contains(&i) && !is_own(&s.name) {
            out.push(Deviation::Unexpected(s.clone()));
        }
    }
    out
}

/// Datorns eget namn.
pub fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> Topology {
        let mut t = (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "01a")
            .unwrap()
            .build)();
        for n in &mut t.nodes {
            n.lldp = true;
        }
        t
    }

    fn id(t: &Topology, name: &str) -> NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    fn nb(local: &str, name: &str, port: &str) -> Neighbor {
        Neighbor {
            local: local.into(),
            name: name.into(),
            port: port.into(),
        }
    }

    #[test]
    fn bara_exakta_argument() {
        let t = lab();
        let c = config(&t, t.node(id(&t, "br0")).unwrap()).unwrap();
        let argv = start_argv(&c);
        assert_eq!(argv[1..].join(" "), format!("lldp start {} br0 - v-a,v-b", c.id));
        let ok = |s: &str| args_ok(&s.split(' ').map(String::from).collect::<Vec<_>>());
        assert!(ok("start 1 br0 - v-a,v-b") && ok("start 2 a a eth0") && ok("stop 1") && ok("show 1"));
        for bad in [
            "start 1 br0 - v-a;id",
            "start 2 a b eth0",
            "start 1 br0 - ",
            "start 01 br0 - v-a",
            "start 1 br0 -",
            "stop ../1",
            "show 1 2",
            "run 1",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn tolkar_lldpcli() {
        let one = r#"{"lldp":{"interface":{"eth0":{"via":"LLDP",
            "chassis":{"s":{"id":{"type":"mac","value":"aa:bb"}}},
            "port":{"id":{"type":"ifname","value":"sg"}}}}}}"#;
        assert_eq!(parse_neighbors(one).unwrap(), [nb("eth0", "s", "sg")]);
        let many = r#"{"lldp":{"interface":[
            {"sg":{"chassis":{"g":{}},"port":{"id":{"value":"eth0"}}}},
            {"sh":{"chassis":{"id":{"value":"aa:bb"}},"port":{"id":{"value":"eth1"}}}}]}}"#;
        assert_eq!(
            parse_neighbors(many).unwrap(),
            [nb("sg", "g", "eth0"), nb("sh", "aa:bb", "eth1")]
        );
        assert_eq!(parse_neighbors(r#"{"lldp":{}}"#).unwrap(), []);
        assert!(parse_neighbors("skräp").is_none() && parse_neighbors("{}").is_none());
    }

    #[test]
    fn saknad_ovantad_och_fel_port() {
        let t = lab();
        let br = id(&t, "br0");
        let both = [nb("v-a", "a", "eth0"), nb("v-b", "b", "eth0")];
        assert_eq!(expected(&t, br), both);
        assert!(compare(&t, br, &both, "dator").is_empty());
        let d = compare(&t, br, &[nb("v-a", "a", "eth1")], "dator");
        assert!(matches!(&d[0], Deviation::WrongPort { expected, .. } if expected == "eth0"));
        assert!(matches!(&d[1], Deviation::Missing { name, .. } if name == "b"));
        // Datorns egen lldpd räknas inte, men en främmande granne gör det.
        let mut seen = both.to_vec();
        seen.push(nb("v-a", "dator", "v-a"));
        assert!(compare(&t, br, &seen, "dator").is_empty());
        seen.push(nb("v-b", "annan", "x"));
        let d = compare(&t, br, &seen, "dator");
        assert!(matches!(&d[..], [Deviation::Unexpected(n)] if n.name == "annan"));
        assert!(d[0].text().starts_with("Oväntad"));
        // En nod utan LLDP väntas inte höras.
        let mut t = t;
        let b = id(&t, "b");
        t.node_mut(b).unwrap().lldp = false;
        assert_eq!(expected(&t, br), [nb("v-a", "a", "eth0")]);
    }
}
