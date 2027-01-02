//! Ett labb över flera datorer.
//!
//! Ritningen har en lista med datorer ([`Machine`]) och en nod kan höra till en
//! av dem (`Node::machine`). Utan val hör den till den här datorn, som har
//! numret [`LOCAL`].
//!
//! - **Planen** räknas ut en gång per dator, på hela ritningen, men bara för
//!   datorns egna noder och kablar (`Topology::here`). Kommandona märks med
//!   datorn (`Cmd::machine`) och slås ihop steg för steg.
//! - **En kabel mellan två datorer** blir en VXLAN-enhet i vardera änden, med
//!   VNI [`VNI_BASE`] + kabelns nummer och UDP-port [`PORT`]. Enheten skapas
//!   direkt i nodens namnrymd, men dess yttre trafik går i datorns vanliga nät.
//! - **Körningen** går till en egen `natlabb helper` per dator, startad med
//!   användarens egen `ssh` och `sudo -n` (se [`ssh_command`]). Samma protokoll
//!   och samma version som lokalt. Lösenord frågas aldrig och sparas aldrig.
//! - **Frågor** (liveinfo, konsol, ping) går till nodens dator: [`Fleet::route`]
//!   läser av det ur argumenten.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::backend::{Owners, Runner, Skipped, collect_owners, filter_teardown};
use crate::exec::{Executor, Output};
use crate::model::{Link, Node, NodeId, NodeKind, Placement, Topology};
use crate::plan::{self, Cmd, Plan, PlanOptions, Step};
use crate::validate::{Problem, Severity};

/// En annan dator som labbet byggs på.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Machine {
    /// Från 1; 0 är den här datorn.
    pub id: u32,
    #[serde(default)]
    pub name: String,
    /// Datorns IPv4-adress i nätet mellan datorerna (dit VXLAN-trafiken går).
    #[serde(default)]
    pub address: String,
    /// `användare@dator` eller ett `Host` ur `~/.ssh/config`.
    #[serde(default)]
    pub ssh: String,
}

/// Numret på den här datorn.
pub const LOCAL: u32 = 0;
/// Första VNI:t för kablar mellan datorer. VNI från hit till 16777215 är
/// Nätlabbs; `validate` nekar egna tunnlar där.
pub const VNI_BASE: u32 = 16_000_000;
/// UDP-porten för kablar mellan datorer (skild från 4789, som egna tunnlar och
/// Open vSwitch använder).
pub const PORT: u16 = 14789;
/// MTU på en kabel mellan datorer: 1500 minus VXLAN-huvudet.
pub const MTU: u16 = 1450;
/// Markören framför ett kommando som ska till en viss dator (se [`on`]). Den
/// tas bort innan något körs.
const ON: &str = "@dator";
/// Står för Nätlabbs eget program i ett kommando till en annan dator, där det
/// kan ligga på en annan plats. Hjälpprocessen byter det mot sig själv.
const PROGRAM: &str = "@natlabb";

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ligger någon nod på en annan dator?
pub fn used(t: &Topology) -> bool {
    t.nodes.iter().any(|n| n.machine.is_some())
}

/// Datorn noden hör till.
pub fn machine_of(t: &Topology, node: NodeId) -> u32 {
    t.node(node).and_then(|n| n.machine).unwrap_or(LOCAL)
}

/// Datorerna som har noder, den här först.
pub fn used_ids(t: &Topology) -> Vec<u32> {
    let mut v: Vec<u32> = t.nodes.iter().map(|n| n.machine.unwrap_or(LOCAL)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Datorns namn för användaren.
pub fn name_of(t: &Topology, id: u32) -> String {
    if id == LOCAL {
        return "den här datorn".into();
    }
    match t.machines.iter().find(|m| m.id == id) {
        Some(m) if !m.name.trim().is_empty() => m.name.clone(),
        _ => format!("dator {id}"),
    }
}

/// Datorns adress i nätet mellan datorerna.
fn address_of(t: &Topology, id: u32) -> String {
    if id == LOCAL {
        t.local_address.trim().to_string()
    } else {
        t.machines
            .iter()
            .find(|m| m.id == id)
            .map(|m| m.address.trim().to_string())
            .unwrap_or_default()
    }
}

/// Går kabeln mellan två datorer? Ger datorn i vardera änden.
pub fn cross(t: &Topology, l: &Link) -> Option<(u32, u32)> {
    let (a, b) = (machine_of(t, l.a.node), machine_of(t, l.b.node));
    (a != b).then_some((a, b))
}

/// Kabelns VNI när den går mellan två datorer.
pub fn vni(l: &Link) -> u32 {
    VNI_BASE + l.id
}

/// Det som avgör hur en kabels tunnel byggs: ändras det byggs kabeln om.
pub fn tunnel(t: &Topology, l: &Link) -> Option<(String, String, u32, u32)> {
    let (a, b) = cross(t, l)?;
    Some((address_of(t, a), address_of(t, b), a, b))
}

/// Kommandot som skapar den lokala änden av en kabel till en annan dator.
/// `place` är den lokala änden, `peer` noden i andra änden.
pub fn tunnel_argv(t: &Topology, l: &Link, local: NodeId, peer: NodeId, place: &Placement) -> Vec<String> {
    let mut a: Vec<String> = ["ip", "link", "add", "name", &place.ifname]
        .map(String::from)
        .to_vec();
    if let Some(ns) = &place.ns {
        a.extend(["netns".to_string(), ns.clone()]);
    }
    a.extend(
        [
            "mtu",
            &MTU.to_string(),
            "type",
            "vxlan",
            "id",
            &vni(l).to_string(),
            "dstport",
            &PORT.to_string(),
            "local",
            &address_of(t, machine_of(t, local)),
            "remote",
            &address_of(t, machine_of(t, peer)),
        ]
        .map(String::from),
    );
    a
}

/// Nycklar som båda sidorna av en VPN-tunnel delar, skapade en gång för alla
/// datorers delplaner.
#[derive(Debug, Default)]
pub struct SharedKeys {
    pub wireguard: Vec<crate::vpn::Gateway>,
    pub openvpn: Option<Vec<u8>>,
    pub ipsec: Vec<crate::ipsec::PairKey>,
}

fn with_keys(opts: &PlanOptions, t: &Topology) -> PlanOptions {
    let mut o = opts.clone();
    let any = |f: fn(&crate::model::Service) -> bool| t.nodes.iter().any(|n| n.ns.services.iter().any(f));
    o.keys = Some(Arc::new(SharedKeys {
        wireguard: if any(crate::vpn::is_wireguard) {
            crate::vpn::gateways(t)
        } else {
            Vec::new()
        },
        openvpn: any(crate::vpn::is_openvpn)
            .then(crate::vpn::new_static_key)
            .flatten(),
        ipsec: if any(crate::ipsec::is_ipsec) {
            crate::ipsec::pair_keys(t)
        } else {
            Vec::new()
        },
    }));
    o
}

/// Ritningen sedd från datorn `m`.
pub fn part(t: &Topology, m: u32) -> Topology {
    let mut p = t.clone();
    p.here = Some(m);
    p
}

/// En dators del av ritningen: noderna på datorn och kablarna som rör dem.
#[derive(Debug)]
pub struct Part {
    pub machine: u32,
    /// Hela ritningen med `here` satt (noder på andra datorer behövs som
    /// referens, men byggs inte).
    pub topo: Topology,
    pub nodes: Vec<NodeId>,
    pub links: Vec<crate::model::LinkId>,
}

/// En kabel mellan två datorer.
#[derive(Debug, PartialEq, Eq)]
pub struct Cross {
    pub link: crate::model::LinkId,
    pub vni: u32,
    pub a: u32,
    pub b: u32,
}

/// Delar upp ritningen per dator.
pub fn split(t: &Topology) -> (Vec<Part>, Vec<Cross>) {
    let parts = used_ids(t)
        .into_iter()
        .map(|m| {
            let topo = part(t, m);
            Part {
                machine: m,
                nodes: t
                    .nodes
                    .iter()
                    .filter(|n| topo.is_here(n.id))
                    .map(|n| n.id)
                    .collect(),
                links: t
                    .links
                    .iter()
                    .filter(|l| topo.is_here(l.a.node) || topo.is_here(l.b.node))
                    .map(|l| l.id)
                    .collect(),
                topo,
            }
        })
        .collect();
    let cables = t
        .links
        .iter()
        .filter_map(|l| {
            cross(t, l).map(|(a, b)| Cross {
                link: l.id,
                vni: vni(l),
                a,
                b,
            })
        })
        .collect();
    (parts, cables)
}

/// Slår ihop delplaner steg för steg: alla datorers namnrymder, sedan alla
/// datorers kablar och så vidare, i samma ordning som för en dator.
fn merge(parts: Vec<Vec<Step>>) -> Vec<Step> {
    let mut out: Vec<Step> = Vec::new();
    for steps in parts {
        let mut at = 0;
        for s in steps {
            match out[at..].iter().position(|o| o.title == s.title) {
                Some(i) => {
                    out[at + i].cmds.extend(s.cmds);
                    at += i + 1;
                }
                None => {
                    out.insert(at, s);
                    at += 1;
                }
            }
        }
    }
    out
}

fn tag(steps: &mut [Step], m: u32) {
    for s in steps {
        for c in &mut s.cmds {
            c.machine = Some(m);
        }
    }
}

fn combine(plans: Vec<(u32, Plan)>) -> Plan {
    let (mut steps, mut restore) = (Vec::new(), Vec::new());
    for (m, mut p) in plans {
        tag(&mut p.steps, m);
        tag(&mut p.restore, m);
        steps.push(p.steps);
        restore.push(p.restore);
    }
    Plan {
        steps: merge(steps),
        restore: merge(restore),
    }
}

/// Planen för en ritning på flera datorer.
pub fn build_plan(t: &Topology, opts: &PlanOptions) -> Plan {
    let opts = with_keys(opts, t);
    combine(
        used_ids(t)
            .into_iter()
            .map(|m| (m, plan::build_plan(&part(t, m), &opts)))
            .collect(),
    )
}

/// Uppdateringen när någon av ritningarna ligger på flera datorer.
pub fn diff_plan(old: &Topology, new: &Topology, opts: &PlanOptions) -> Plan {
    let opts = with_keys(opts, new);
    let mut ids = used_ids(old);
    ids.extend(used_ids(new));
    ids.sort_unstable();
    ids.dedup();
    combine(
        ids.into_iter()
            .map(|m| (m, plan::diff_plan(&part(old, m), &part(new, m), &opts)))
            .collect(),
    )
}

/// Nedrivningen för en ritning på flera datorer.
pub fn teardown_plan(t: &Topology) -> Plan {
    combine(
        used_ids(t)
            .into_iter()
            .map(|m| (m, plan::teardown_plan(&part(t, m))))
            .collect(),
    )
}

// ------------------------------------------------------------- kontroller

/// Är `s` ett ssh-mål som inte kan tolkas som en flagga eller av ett skal?
pub fn valid_target(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 200 {
        return Err("ssh-målet ska vara 1 till 200 tecken".into());
    }
    let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':' | '[' | ']');
    if !s.chars().all(ok) {
        return Err("ssh-målet får bara innehålla bokstäver, siffror och . _ - @ : [ ]".into());
    }
    if s.split('@').any(|p| p.is_empty() || p.starts_with('-')) || s.matches('@').count() > 1 {
        return Err(
            "ssh-målet skrivs användare@dator eller dator, och ingen del börjar med bindestreck".into(),
        );
    }
    Ok(())
}

fn problem(
    out: &mut Vec<Problem>,
    severity: Severity,
    node: Option<NodeId>,
    link: Option<u32>,
    message: String,
) {
    out.push(Problem {
        severity,
        node,
        link,
        message,
    });
}

/// Kontrollerna för datorlistan och det som inte går att dela.
pub fn validate(t: &Topology, out: &mut Vec<Problem>) {
    use Severity::{Error, Warning};
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    let mut addresses = HashSet::new();
    for m in &t.machines {
        let name = name_of(t, m.id);
        if m.id == LOCAL || !ids.insert(m.id) {
            problem(
                out,
                Error,
                None,
                None,
                format!("{name}: datorns nummer används redan."),
            );
        }
        if m.name.trim().is_empty() || !names.insert(m.name.trim().to_string()) {
            problem(
                out,
                Error,
                None,
                None,
                format!("{name}: varje dator behöver ett eget namn."),
            );
        }
        if let Err(e) = valid_target(&m.ssh) {
            problem(out, Error, None, None, format!("{name}: {e}."));
        }
        if m.address.trim().parse::<Ipv4Addr>().is_err() {
            problem(
                out,
                Error,
                None,
                None,
                format!("{name}: ange datorns IPv4-adress mot de andra."),
            );
        } else if !addresses.insert(m.address.trim().to_string()) {
            problem(
                out,
                Error,
                None,
                None,
                format!("{name}: två datorer har samma adress."),
            );
        }
    }
    let user_vni = t
        .nodes
        .iter()
        .flat_map(|n| n.ns.vxlans.iter().chain(&n.switch.vxlans).map(move |v| (n, v)));
    if used(t) {
        for (n, v) in user_vni {
            if v.vni >= VNI_BASE {
                problem(
                    out,
                    Error,
                    Some(n.id),
                    None,
                    format!(
                        "{}: VNI {} är reserverat för kablar mellan datorer (från {VNI_BASE}).",
                        n.name, v.vni
                    ),
                );
            }
        }
    } else {
        return;
    }
    for n in &t.nodes {
        let Some(m) = n.machine else { continue };
        if !t.machines.iter().any(|x| x.id == m) {
            problem(
                out,
                Error,
                Some(n.id),
                None,
                format!("{}: datorn finns inte i listan.", n.name),
            );
        }
        if n.kind == NodeKind::Vm || n.kind.is_cloud() {
            problem(
                out,
                Error,
                Some(n.id),
                None,
                format!(
                    "{}: virtuella maskiner och Azure-noder kan bara ligga på den här datorn.",
                    n.name
                ),
            );
        }
    }
    // IoT-nätet styrs och läses bara på den här datorn.
    for n in &t.nodes {
        if crate::iot::used(t) && (n.ns.iot.is_some() || crate::iot::broker_service(n).is_some()) {
            problem(
                out,
                Error,
                Some(n.id),
                None,
                format!("{}: IoT-nät går inte när labbet ligger på flera datorer.", n.name),
            );
        }
    }
    // Styrnätet läses och skrivs bara på den här datorn.
    for n in &t.nodes {
        if crate::modbus::on_node(n) {
            problem(
                out,
                Error,
                Some(n.id),
                None,
                format!(
                    "{}: industrinät går inte när labbet ligger på flera datorer.",
                    n.name
                ),
            );
        }
    }
    // Gästportalen startas och läses bara på den här datorn.
    for n in &t.nodes {
        if crate::gastportal::enabled(n) {
            problem(
                out,
                Error,
                Some(n.id),
                None,
                format!(
                    "{}: gästportalen går inte när labbet ligger på flera datorer.",
                    n.name
                ),
            );
        }
    }
    // Telefonerna och växeln startas och styrs bara på den här datorn.
    for n in &t.nodes {
        if used(t) && (n.ns.phone.is_some() || crate::voip::is_pbx(n)) {
            problem(
                out,
                Error,
                Some(n.id),
                None,
                format!(
                    "{}: IP-telefoni går inte när labbet ligger på flera datorer.",
                    n.name
                ),
            );
        }
    }
    let name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str()).to_string();
    let bonded: HashSet<u32> = crate::bond::groups(t).into_iter().flat_map(|g| g.links).collect();
    for l in &t.links {
        let Some((a, b)) = cross(t, l) else { continue };
        let what = format!(
            "Kabeln {} till {} går mellan två datorer",
            name(l.a.node),
            name(l.b.node)
        );
        if l.is_radio() {
            problem(
                out,
                Error,
                None,
                Some(l.id),
                format!("{what}: trådlöst går bara inom en dator."),
            );
        }
        if bonded.contains(&l.id) {
            problem(
                out,
                Error,
                None,
                Some(l.id),
                format!("{what}: länkaggregering och MLAG kräver att kablarna ligger på samma dator."),
            );
        }
        if [l.a.node, l.b.node]
            .iter()
            .any(|id| t.node(*id).is_some_and(|n| n.kind.is_single_iface()))
        {
            problem(
                out,
                Error,
                None,
                Some(l.id),
                format!(
                    "{what}: ett befintligt gränssnitt, en VM eller en Azure-nod måste ligga på samma dator som enheten det är kopplat till."
                ),
            );
        }
        for x in [a, b] {
            if address_of(t, x).parse::<Ipv4Addr>().is_err() {
                let msg = if x == LOCAL {
                    "Ange den här datorns adress mot de andra datorerna (menyn Nät, Datorer).".to_string()
                } else {
                    format!("{}: ange datorns IPv4-adress.", name_of(t, x))
                };
                if !out.iter().any(|p| p.message == msg) {
                    problem(out, Error, None, None, msg);
                }
            }
        }
        if [&l.a, &l.b]
            .iter()
            .any(|e| e.iface.mtu.is_some_and(|m| m > u32::from(MTU)))
        {
            problem(
                out,
                Warning,
                None,
                Some(l.id),
                format!("{what}: en MTU över {MTU} får inte plats i tunneln utan att paketen delas."),
            );
        } else {
            problem(
                out,
                Warning,
                None,
                Some(l.id),
                format!("{what} och får MTU {MTU} i stället för 1500."),
            );
        }
    }
    let spread = |ids: Vec<NodeId>| {
        let mut m: Vec<u32> = ids.iter().map(|id| machine_of(t, *id)).collect();
        m.sort_unstable();
        m.dedup();
        m.len() > 1
    };
    let dot1x = t
        .nodes
        .iter()
        .filter(|n| crate::dot1x::involved(t, n))
        .map(|n| n.id)
        .collect();
    let mlag = crate::mlag::watchers(t).iter().map(|w| w.id).collect();
    let wifi = t
        .nodes
        .iter()
        .filter(|n| crate::wifi::ap(n).is_some())
        .map(|n| n.id)
        .chain(
            t.links
                .iter()
                .filter(|l| l.is_radio())
                .flat_map(|l| [l.a.node, l.b.node]),
        )
        .collect();
    let certs = t
        .nodes
        .iter()
        .filter(|n| {
            n.ns.services.iter().any(|s| {
                crate::webcert::enabled(s)
                    || crate::ipsec::is_ipsec(s) && s.ipsec_auth == crate::model::IpsecAuth::Certificate
            })
        })
        .map(|n| n.id)
        .collect();
    let https: HashSet<u32> = t
        .nodes
        .iter()
        .filter(|n| n.creates_netns() && n.ns.services.iter().any(crate::webcert::enabled))
        .map(|n| n.machine.unwrap_or(LOCAL))
        .collect();
    if used(t)
        && let Some((gw, _)) = crate::zerotrust::gateways(t).first()
    {
        problem(
            out,
            Error,
            Some(gw.id),
            None,
            format!(
                "{}: en åtkomstgateway fungerar inte i ett labb som är delat på flera datorer.",
                gw.name
            ),
        );
    }
    let distrust = |n: &&Node| crate::webcert::trusts(n) && !https.contains(&n.machine.unwrap_or(LOCAL));
    if !https.is_empty()
        && let Some(n) = t.nodes.iter().find(distrust)
    {
        problem(
            out,
            Warning,
            Some(n.id),
            None,
            format!(
                "{}: litar inte på labbets CA, eftersom webbservern med HTTPS ligger på en annan dator.",
                n.name
            ),
        );
    }
    for n in t.nodes.iter().filter(|n| n.kind.is_switch()) {
        for (tap, _) in crate::span::taps(t, n) {
            if machine_of(t, tap) != machine_of(t, n.id) {
                problem(
                    out,
                    Error,
                    Some(n.id),
                    None,
                    format!(
                        "{}: enheten som tar emot portspeglingen måste ligga på samma dator som switchen.",
                        n.name
                    ),
                );
            }
        }
    }
    let dnssec = t
        .nodes
        .iter()
        .filter(|n| crate::dnssec::involved(n))
        .map(|n| n.id)
        .collect();
    for (what, ids) in [
        ("802.1X", dot1x),
        ("MLAG", mlag),
        ("Trådlöst nät", wifi),
        ("HTTPS och IPsec med certifikat", certs),
        ("DNSSEC", dnssec),
    ] {
        if spread(ids) {
            problem(
                out,
                Error,
                None,
                None,
                format!("{what}: alla enheter som ingår måste ligga på samma dator."),
            );
        }
    }
}

// ------------------------------------------------------------------- ssh

/// Programmet som startas som `ssh`. I felsökningsbyggen (testerna) kan
/// `NATLABB_SSH` peka ut ett annat; ett utgivet program använder alltid `ssh`.
fn ssh_program() -> std::ffi::OsString {
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("NATLABB_SSH") {
        return p;
    }
    "ssh".into()
}

/// Argumenten till `ssh` för att starta hjälpprocessen på `target`. Nyckeln
/// måste gå att använda utan att något frågas (`BatchMode`), och värdnyckeln
/// kontrolleras som vanligt.
pub fn ssh_args(target: &str) -> Vec<String> {
    [
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=3",
        "--",
        target,
        "sudo",
        "-n",
        "natlabb",
        "helper",
    ]
    .map(String::from)
    .to_vec()
}

/// `ssh`-kommandot för `target`. Körs programmet som root via `sudo` används
/// ändå användarens egna nycklar och `~/.ssh/config`.
pub fn ssh_command(target: &str) -> Result<Command, String> {
    valid_target(target)?;
    let mut c = as_user(Command::new(ssh_program()));
    c.args(ssh_args(target));
    Ok(c)
}

/// `ssh` till `target` för ett annat kommando än hjälpprocessen (utan `sudo`), med samma
/// kontroll av målet och samma val för nycklar och värdnyckel.
pub fn ssh_to(target: &str, remote: &[&str]) -> Result<Command, String> {
    valid_target(target)?;
    let mut c = as_user(Command::new(ssh_program()));
    let mut args = ssh_args(target);
    args.truncate(args.len() - 4);
    // Bron behöver ingen agent och inga tunnlar, vad `~/.ssh/config` än säger.
    c.args(["-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"]);
    c.args(args).args(remote);
    Ok(c)
}

/// Under `sudo` körs `ssh` som den vanliga användaren, med dennes nycklar.
fn as_user(mut c: Command) -> Command {
    // SAFETY: geteuid har inga förutsättningar.
    if unsafe { libc::geteuid() } == 0
        && let Some((uid, gid, user, home)) = sudo_user()
    {
        use std::os::unix::process::CommandExt;
        c.uid(uid)
            .gid(gid)
            .env("HOME", home)
            .env("USER", &user)
            .env("LOGNAME", &user);
    }
    c
}

/// Användaren bakom `sudo`: (uid, gid, namn, hemkatalog).
fn sudo_user() -> Option<(u32, u32, String, String)> {
    let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    if uid == 0 {
        return None;
    }
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 6 && f[2].parse() == Ok(uid)).then(|| {
            (
                uid,
                f[3].parse().unwrap_or(uid),
                f[0].to_string(),
                f[5].to_string(),
            )
        })
    })
}

/// Förklaring till ett vanligt fel från ssh eller sudo.
pub fn explain(error: &str) -> String {
    let hint = if error.contains("starta hjälpprocessen") && error.contains("No such file") {
        "Programmet ssh finns inte på den här datorn. Installera openssh-client."
    } else if error.contains("Permission denied") {
        "Sätt upp en ssh-nyckel som går att använda utan att skriva något (ssh-keygen och ssh-copy-id, eller ssh-agent). Nätlabb frågar aldrig efter lösenord."
    } else if error.contains("Host key verification failed") {
        "Anslut en gång för hand med ssh och godkänn datorns nyckel."
    } else if error.contains("a password is required") || error.contains("a terminal is required") {
        "sudo frågar efter lösenord på den andra datorn. Lägg till en rad för natlabb helper i sudoers, se handboken: Ett labb över flera datorer."
    } else if error.contains("command not found") || error.contains("No such file") {
        "Installera samma version av Nätlabb på den andra datorn."
    } else {
        ""
    };
    if hint.is_empty() {
        error.to_string()
    } else {
        format!("{error}\n{hint}")
    }
}

// ----------------------------------------------------------------- flottan

/// Märker ett kommando med datorn det ska till.
pub fn on(m: u32, argv: &[String]) -> Vec<String> {
    let mut v = vec![ON.to_string(), m.to_string()];
    v.extend_from_slice(argv);
    v
}

/// Delar upp ett märkt kommando i (dator, argument).
pub fn untag(argv: &[String]) -> (Option<u32>, &[String]) {
    if argv.len() >= 2
        && argv[0] == ON
        && let Ok(m) = argv[1].parse()
    {
        (Some(m), &argv[2..])
    } else {
        (None, argv)
    }
}

/// Kommandot som det skickas till en annan dator, se [`PROGRAM`].
pub fn outgoing(mut argv: Vec<String>) -> Vec<String> {
    let exe = crate::rstpd::exe();
    for a in argv.iter_mut().filter(|a| **a == exe) {
        *a = PROGRAM.into();
    }
    argv
}

/// Det mottagna kommandot med det egna programmet i stället för [`PROGRAM`].
/// Körs före kontrollen i `allow`.
pub fn incoming(mut argv: Vec<String>) -> Vec<String> {
    for a in argv.iter_mut().filter(|a| *a == PROGRAM) {
        *a = crate::rstpd::exe();
    }
    argv
}

/// Noden i en fråga till en av Nätlabbs egna tjänster (`natlabb lldp show 5`),
/// som går på numret i stället för namnet.
fn service_node(argv: &[String]) -> Option<NodeId> {
    let [exe, command, _, id, ..] = argv else {
        return None;
    };
    let ours = [crate::rstpd::COMMAND, crate::lldp::COMMAND, crate::snoop::COMMAND];
    (ours.contains(&command.as_str()) && *exe == crate::rstpd::exe())
        .then(|| id.parse().ok())
        .flatten()
}

/// Vilka namn som finns på vilken dator.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Routes {
    machines: Vec<Machine>,
    /// Namnrymder.
    spaces: HashMap<String, u32>,
    /// Andra namn i ett kommando: noder, containrar och gränssnitt i en annan
    /// dators egen namnrymd.
    names: HashMap<String, u32>,
    /// Noderna på andra datorer.
    nodes: HashMap<NodeId, u32>,
}

impl Routes {
    /// Namnen i ritningarna (det byggda och det ritade); den första vinner.
    pub fn of(topos: &[&Topology]) -> Routes {
        let mut r = Routes::default();
        let mut local: HashSet<String> = HashSet::new();
        for t in topos {
            for m in &t.machines {
                if !r.machines.iter().any(|x| x.id == m.id) {
                    r.machines.push(m.clone());
                }
            }
            for n in &t.nodes {
                let m = n.machine.unwrap_or(LOCAL);
                for name in node_names(t, n) {
                    if m == LOCAL {
                        local.insert(name);
                    } else {
                        r.names.entry(name).or_insert(m);
                    }
                }
                if m != LOCAL {
                    r.nodes.entry(n.id).or_insert(m);
                }
                if m != LOCAL && n.creates_netns() {
                    r.spaces.entry(n.name.clone()).or_insert(m);
                    if crate::dot1x::involved(t, n) {
                        r.spaces.entry(crate::dot1x::ns_name(n.id)).or_insert(m);
                    }
                }
            }
        }
        // Ett namn som finns på båda (t.ex. `eth0` på ett befintligt kort) går
        // inte att skilja på, så det stannar här.
        r.names.retain(|k, _| !local.contains(k));
        r
    }

    /// Datorn ett kommando ska till.
    pub fn route(&self, argv: &[String]) -> u32 {
        let ns = match argv {
            [ip, netns, exec, ns, ..] if ip == "ip" && netns == "netns" && exec == "exec" => Some(ns),
            [ip, rest @ ..] if ip == "ip" => rest
                .iter()
                .position(|a| a == "-n" || a == "-netns")
                .and_then(|i| rest.get(i + 1)),
            _ => None,
        };
        if let Some(ns) = ns {
            return self.spaces.get(ns).copied().unwrap_or(LOCAL);
        }
        if let Some(id) = service_node(argv) {
            return self.nodes.get(&id).copied().unwrap_or(LOCAL);
        }
        argv.iter()
            .find_map(|a| self.names.get(a).copied())
            .unwrap_or(LOCAL)
    }
}

/// Namnen en nod har utanför sin namnrymd.
fn node_names(t: &Topology, n: &Node) -> Vec<String> {
    let mut v = vec![n.name.clone()];
    if n.kind == NodeKind::Container {
        v.push(n.container_name().to_string());
    }
    if n.netns().is_none() {
        for l in t.links_of(n.id) {
            if let Some((me, peer)) = l.ends_for(n.id)
                && let Some(p) = t.placement(me, peer)
            {
                v.push(p.ifname);
            }
        }
    }
    v
}

type Slot = Arc<Mutex<Option<(Result<Executor, String>, Instant)>>>;

/// Anslutningarna till de andra datorerna, öppnade när de behövs.
#[derive(Default)]
pub struct Fleet {
    routes: Mutex<Routes>,
    slots: Mutex<HashMap<u32, Slot>>,
}

/// Så länge väntar ett misslyckat försök innan nästa.
const RETRY: Duration = Duration::from_secs(5);

impl Fleet {
    pub fn new(topos: &[&Topology]) -> Fleet {
        let f = Fleet::default();
        f.update(topos);
        f
    }

    /// Byter vad som finns var; anslutningarna behålls så länge målet är detsamma.
    pub fn update(&self, topos: &[&Topology]) {
        let new = Routes::of(topos);
        let mut routes = lock(&self.routes);
        if *routes == new {
            return;
        }
        lock(&self.slots).retain(|id, _| {
            let ssh = |r: &Routes| r.machines.iter().find(|m| m.id == *id).map(|m| m.ssh.clone());
            ssh(&routes) == ssh(&new)
        });
        *routes = new;
    }

    pub fn route<'a>(&self, argv: &'a [String]) -> (u32, &'a [String]) {
        match untag(argv) {
            (Some(m), rest) => (m, rest),
            (None, rest) => (lock(&self.routes).route(rest), rest),
        }
    }

    fn slot(&self, m: u32) -> Slot {
        lock(&self.slots).entry(m).or_default().clone()
    }

    /// Anslutningen till datorn `m`. Kan ta några sekunder.
    pub fn connect(&self, m: u32) -> Result<Executor, String> {
        let slot = self.slot(m);
        let mut s = lock(&slot);
        match &*s {
            Some((Ok(ex), _)) if ex.alive() => return Ok(ex.clone()),
            Some((Err(e), at)) if at.elapsed() < RETRY => return Err(e.clone()),
            _ => {}
        }
        let machine = lock(&self.routes).machines.iter().find(|x| x.id == m).cloned();
        let result = match machine {
            Some(machine) => ssh_command(&machine.ssh)
                .and_then(|c| Executor::start_remote(c).map_err(|e| e.to_string()))
                .map_err(|e| format!("{} går inte att nå: {}", machine.name, explain(&e))),
            None => Err(format!("dator {m} finns inte i listan")),
        };
        *s = Some((result.clone(), Instant::now()));
        result
    }

    /// Senaste kända läge: `None` om inget försökts (eller det pågår).
    pub fn status(&self, m: u32) -> Option<Result<(), String>> {
        let slot = lock(&self.slots).get(&m)?.clone();
        let s = slot.try_lock().ok()?;
        match &*s {
            Some((Ok(ex), _)) if ex.alive() => Some(Ok(())),
            Some((Ok(_), _)) => Some(Err("anslutningen bröts".into())),
            Some((Err(e), _)) => Some(Err(e.clone())),
            None => None,
        }
    }

    /// Öppna anslutningar (för att hämta deras händelser).
    pub fn open(&self) -> Vec<(u32, Executor)> {
        let slots: Vec<(u32, Slot)> = lock(&self.slots).iter().map(|(k, v)| (*k, v.clone())).collect();
        slots
            .into_iter()
            .filter_map(|(m, s)| match s.try_lock().ok()?.as_ref()? {
                (Ok(ex), _) => Some((m, ex.clone())),
                _ => None,
            })
            .collect()
    }
}

/// En körare för flera datorer: den här datorns kommandon går till `local`,
/// de andra till deras hjälpprocesser. Utan andra datorer är det `local`.
pub fn runner(topos: &[&Topology], local: Runner) -> Runner {
    if topos.iter().all(|t| t.machines.is_empty()) {
        return local;
    }
    let fleet = Fleet::new(topos);
    Arc::new(move |c: &Cmd| {
        let tagged = match c.machine {
            Some(m) => on(m, &c.argv),
            None => c.argv.clone(),
        };
        let (m, argv) = fleet.route(&tagged);
        let mut c = Cmd {
            argv: argv.to_vec(),
            machine: None,
            ..c.clone()
        };
        if m == LOCAL {
            return local(&c);
        }
        match fleet.connect(m) {
            Ok(ex) => {
                c.argv = outgoing(argv.to_vec());
                Ok(ex.run_cmd_blocking(&c))
            }
            Err(e) => Ok(Output {
                stderr: e,
                ..Default::default()
            }),
        }
    })
}

// ------------------------------------------------------- hjälp till motorn

fn on_runner(run: &Runner, m: u32) -> impl Fn(&Cmd) -> anyhow::Result<Output> + '_ {
    move |c| {
        let mut c = c.clone();
        c.machine = Some(m);
        run(&c)
    }
}

/// Svarar datorn? `Err` är felet.
fn probe(run: &Runner, m: u32) -> Result<(), String> {
    let c = Cmd::read(["ip", "netns", "list"].map(String::from).to_vec());
    match on_runner(run, m)(&c) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(o.stderr.trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Svarar alla andra datorer som planen rör? Kontrolleras innan något ändras.
/// `Err` är (platsen för datorns första kommando, felet).
pub fn preflight(run: &Runner, plan: &Plan) -> Result<(), ((usize, usize), String)> {
    let mut seen = HashSet::new();
    for (si, s) in plan.steps.iter().enumerate() {
        for (ci, c) in s.cmds.iter().enumerate() {
            if let Some(m) = c.machine.filter(|m| *m != LOCAL)
                && seen.insert(m)
                && let Err(e) = probe(run, m)
            {
                return Err(((si, ci), e));
            }
        }
    }
    Ok(())
}

/// Stegen där datorernas kommandon inte beror på varandra.
const INDEPENDENT: &[&str] = &[
    "Containrar",
    "Namnrymder",
    "VRF",
    "Switchar och bryggor",
    "Kablar",
    "Gränssnitt",
];

/// Kör ett steg med en tråd per dator. `None` om steget ska köras i ordning.
/// Ett kommando efter ett fel på samma dator körs inte (`None` i listan) om
/// `stop` är satt.
pub fn parallel(run: &Runner, step: &Step, stop: bool) -> Option<Vec<Option<anyhow::Result<Output>>>> {
    let mut machines: Vec<u32> = step.cmds.iter().filter_map(|c| c.machine).collect();
    machines.sort_unstable();
    machines.dedup();
    if machines.len() < 2 || !INDEPENDENT.contains(&step.title.as_str()) {
        return None;
    }
    let mut out: Vec<Option<anyhow::Result<Output>>> = step.cmds.iter().map(|_| None).collect();
    let done: Vec<(usize, anyhow::Result<Output>)> = std::thread::scope(|s| {
        let handles: Vec<_> = machines
            .iter()
            .map(|m| {
                s.spawn(move || {
                    let mut v = Vec::new();
                    for (i, c) in step
                        .cmds
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.machine == Some(*m))
                    {
                        let r = run(c);
                        let failed = !r.as_ref().is_ok_and(|o| o.ok()) && !c.ignore_error;
                        v.push((i, r));
                        if failed && stop {
                            break;
                        }
                    }
                    v
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for (i, r) in done {
        out[i] = Some(r);
    }
    Some(out)
}

/// Märkena på alla datorer i ritningen. Ett främmande märke någonstans vinner.
pub fn owners(run: &Runner, t: &Topology, journal: HashSet<crate::plan::Resource>) -> Owners {
    let mut all = Owners {
        journal: journal.clone(),
        ..Default::default()
    };
    type Map = Option<std::collections::BTreeMap<String, bool>>;
    let add = |into: &mut Map, from: Map| {
        for (k, v) in from.into_iter().flatten() {
            *into.get_or_insert_default().entry(k).or_insert(true) &= v;
        }
        into.get_or_insert_default();
    };
    for m in used_ids(t) {
        if probe(run, m).is_err() {
            continue;
        }
        let ns: Vec<String> = t
            .nodes
            .iter()
            .filter(|n| n.machine.unwrap_or(LOCAL) == m && n.creates_netns())
            .map(|n| n.name.clone())
            .collect();
        let o = collect_owners(&on_runner(run, m), &ns, journal.clone());
        add(&mut all.namespaces, o.namespaces);
        add(&mut all.host_links, o.host_links);
        add(&mut all.ovs_bridges, o.ovs_bridges);
        add(&mut all.ovs_ports, o.ovs_ports);
    }
    all
}

/// Nedrivningsplanen filtrerad mot vad som finns på varje dator. En dator som
/// inte svarar lämnas, med en förklaring; resten rivs. Ger (plan, lämnat,
/// datorer som inte gick att nå).
pub fn filter(
    run: &Runner,
    full: &Plan,
    t: &Topology,
    journal: &HashSet<crate::plan::Resource>,
    force: bool,
) -> (Plan, Vec<Skipped>, Vec<String>) {
    let (mut plans, mut skipped, mut unreachable) = (Vec::new(), Vec::new(), Vec::new());
    let mut ids: Vec<u32> = full.cmds().filter_map(|c| c.machine).collect();
    ids.sort_unstable();
    ids.dedup();
    for m in ids {
        if let Err(e) = probe(run, m) {
            let name = name_of(t, m);
            skipped.push(Skipped {
                res: None,
                argv: Vec::new(),
                reason: format!("{name}: dess delar av nätet ligger kvar. Riv igen när datorn svarar. ({e})"),
            });
            unreachable.push(name);
            continue;
        }
        let part = Plan {
            steps: full
                .steps
                .iter()
                .map(|s| Step {
                    title: s.title.clone(),
                    cmds: s.cmds.iter().filter(|c| c.machine == Some(m)).cloned().collect(),
                })
                .filter(|s| !s.cmds.is_empty())
                .collect(),
            restore: Vec::new(),
        };
        let ns: Vec<String> = t
            .nodes
            .iter()
            .filter(|n| n.machine.unwrap_or(LOCAL) == m && n.creates_netns())
            .map(|n| n.name.clone())
            .collect();
        let owners = collect_owners(&on_runner(run, m), &ns, journal.clone());
        let (p, s) = filter_teardown(&part, &owners, force);
        plans.push(p.steps);
        skipped.extend(s);
    }
    (
        Plan {
            steps: merge(plans),
            restore: Vec::new(),
        },
        skipped,
        unreachable,
    )
}

/// Liveinfo från alla datorer, ihopslagen.
pub fn collect_live(
    t: &Topology,
    run: &dyn Fn(&[String]) -> anyhow::Result<String>,
) -> crate::inspect::LiveState {
    let mut all = crate::inspect::LiveState::default();
    for m in used_ids(t) {
        let on_m = |argv: &[String]| run(&on(m, argv));
        let l = crate::inspect::collect(&part(t, m), &on_m);
        // Uttömmande, så att ett nytt fält inte glöms bort här.
        let crate::inspect::LiveState {
            ns,
            fdb,
            missing_ns,
            port_security,
            vpn,
            ipsec,
            ospf,
            bgp,
            isis,
            bfd,
            mpls,
            evpn,
            nat64,
            pim,
            mcast,
            rip,
            wifi,
        } = l;
        for (k, v) in ns {
            match all.ns.get_mut(&k) {
                // Datorernas egna namnrymder (nyckeln ""): gränssnitten läggs ihop.
                Some(have) => {
                    have.links.extend(v.links);
                    have.routes.extend(v.routes);
                    have.neigh.extend(v.neigh);
                    have.nft.push_str(&v.nft);
                }
                None => {
                    all.ns.insert(k, v);
                }
            }
        }
        all.fdb.extend(fdb);
        all.missing_ns.extend(missing_ns);
        all.port_security.extend(port_security);
        all.vpn.extend(vpn);
        all.ipsec.extend(ipsec);
        all.ospf.extend(ospf);
        all.bgp.extend(bgp);
        all.isis.extend(isis);
        all.evpn.extend(evpn);
        all.pim.extend(pim);
        all.mcast.extend(mcast);
        all.rip.extend(rip);
        all.wifi.extend(wifi);
        all.bfd.extend(bfd);
        all.mpls.extend(mpls);
        all.nat64.extend(nat64);
    }
    all
}

#[cfg(test)]
#[path = "machines_tests.rs"]
mod tests;
