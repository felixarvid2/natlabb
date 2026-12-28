//! Redundant gateway med VRRP: två eller fler routrar delar en virtuell IP,
//! och datorerna har den som gateway. Den router som har högst prioritet är
//! MASTER och svarar på adressen. Går den ner tar nästa (BACKUP) över.
//!
//! Nätlabb startar `keepalived` direkt i nodens namnrymd, bara med
//! VRRP-delen (`-P`), utan syslog, mejl eller skript. Varje nod får en egen
//! katalog:
//!
//! ```text
//! /run/natlabb/vrrp/<nod>/
//!     keepalived.conf               konfigurationen
//!     keepalived.pid, vrrp.pid      pid-filerna som stoppet läser
//!     keepalived.log                allt keepalived skriver ut
//! ```
//!
//! Stoppas `keepalived` på vanligt sätt tar den bort den virtuella adressen
//! och säger till de andra att ta över direkt.
//!
//! En IPv6-adress ger en egen VRRPv3-instans (keepalived blandar inte
//! familjerna). Den första adressen i en sådan instans ska vara länklokal
//! (RFC 5798), så anges en vanlig adress läggs [`virtual_link_local`] före.
//! Den är densamma på alla routrar i gruppen. keepalived lägger adresserna
//! utan grannkontroll (`nodad`) och skickar oombedda grannannonser när den
//! blir MASTER, så adressen går att använda direkt efter ett byte.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::addressing;
use crate::frr::{iface_name_ok, interfaces, is_link_local};
use crate::model::{Node, NodeId, Topology};
use crate::services::base64;

/// Mappen för nodernas keepalived-kataloger.
pub const RUN_DIR: &str = "/run/natlabb/vrrp";
/// `$0` i skriptet som skriver konfigurationen, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-vrrp";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-vrrp-start";
/// `$0` i stoppskriptet.
pub const STOP_NAME: &str = "natlabb-vrrp-stop";
/// `$0` i skriptet som läser tillståndet.
pub const SHOW_NAME: &str = "natlabb-vrrp-show";
/// Prioriteten en ny instans får. 255 är reserverad för adressens ägare.
pub const DEFAULT_PRIORITY: u8 = 100;

/// En VRRP-instans: en virtuell adress på ett gränssnitt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct VrrpInstance {
    /// Gränssnittet, t.ex. `eth0` eller `eth0.10`.
    pub iface: String,
    /// Virtuellt router-id 1-255. Samma på alla routrar i gruppen.
    pub vrid: u8,
    /// 1-254, högst vinner.
    pub priority: u8,
    /// Den virtuella adressen med prefix, t.ex. `10.0.0.254/24` eller
    /// `fd00:10::254/64`.
    pub address: String,
    /// Routern tar inte tillbaka rollen när den kommer tillbaka (`nopreempt`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub nopreempt: bool,
    /// Sekunder mellan annonseringarna. 0 = 1 sekund.
    #[serde(skip_serializing_if = "is_zero")]
    pub advert: u8,
    /// Ett gränssnitt att bevaka, t.ex. upplänken. Går det ner blir routern
    /// FAULT och en annan tar över. Tomt = inget.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub track: String,
}

impl Default for VrrpInstance {
    fn default() -> Self {
        VrrpInstance {
            iface: "eth0".into(),
            vrid: 1,
            priority: DEFAULT_PRIORITY,
            address: String::new(),
            nopreempt: false,
            advert: 0,
            track: String::new(),
        }
    }
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

/// Adressen och prefixet, om fältet är en användbar IPv4- eller IPv6-adress.
pub fn parse_address(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let ok = match ip {
        IpAddr::V4(x) => (1..=32).contains(&len) && !x.is_broadcast(),
        IpAddr::V6(x) => (1..=128).contains(&len) && !x.is_loopback(),
    };
    (ok && !ip.is_unspecified() && !ip.is_multicast()).then_some((ip, len))
}

/// Den länklokala adress som Nätlabb lägger till i en IPv6-grupp:
/// `fe80::200:5eff:fe00:2<vrid>`, efter VRRP:s virtuella MAC-adress
/// `00:00:5e:00:02:<vrid>`.
pub fn virtual_link_local(vrid: u8) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0x200, 0x5eff, 0xfe00, 0x200 | u16::from(vrid))
}

/// Är instansen en IPv6-instans (VRRPv3)?
pub fn is_v6(i: &VrrpInstance) -> bool {
    parse_address(&i.address).is_some_and(|a| a.0.is_ipv6())
}

/// Adresserna instansen lägger på gränssnittet, i keepaliveds ordning.
pub fn addresses(i: &VrrpInstance) -> Vec<(IpAddr, u8)> {
    match parse_address(&i.address) {
        Some((IpAddr::V6(x), len)) if !is_link_local(x) => {
            vec![(virtual_link_local(i.vrid).into(), 64), (x.into(), len)]
        }
        Some(a) => vec![a],
        None => Vec::new(),
    }
}

/// Går instansen att skriva i konfigurationen? Felet är en mening på svenska.
pub fn check(i: &VrrpInstance) -> Result<(), String> {
    let iface = i.iface.trim();
    if !iface_name_ok(iface) {
        return Err(format!(
            "\"{iface}\" är inget giltigt gränssnittsnamn (t.ex. eth0)."
        ));
    }
    if i.vrid == 0 {
        return Err("VRRP-id ska vara 1-255.".into());
    }
    if i.priority == 0 || i.priority == 255 {
        return Err("Prioriteten ska vara 1-254.".into());
    }
    if parse_address(&i.address).is_none() {
        return Err(format!(
            "\"{}\" är ingen virtuell adress med prefix, t.ex. 10.0.0.254/24 eller fd00:10::254/64.",
            i.address.trim()
        ));
    }
    let track = i.track.trim();
    if !track.is_empty() && !iface_name_ok(track) {
        return Err(format!(
            "\"{track}\" är inget giltigt gränssnittsnamn att bevaka."
        ));
    }
    Ok(())
}

/// Kör noden keepalived?
pub fn enabled(n: &Node) -> bool {
    n.creates_netns() && n.ns.vrrp.iter().any(|i| check(i).is_ok())
}

/// De virtuella adresserna som nodens `iface` kan få.
pub fn virtual_addrs(n: &Node, iface: &str) -> Vec<(IpAddr, u8)> {
    n.ns.vrrp
        .iter()
        .filter(|i| i.iface.trim() == iface && check(i).is_ok())
        .flat_map(addresses)
        .collect()
}

/// `keepalived.conf`. Bara värden som går att tolka skrivs, så att labbfilens
/// text aldrig blir egna konfigurationsrader. Instansen heter `VI_<plats i
/// listan, från 1>`.
pub fn conf(n: &Node) -> String {
    let host: String = n
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let mut out = format!(
        "# Nätlabb: VRRP på {host}.\nglobal_defs {{\n    router_id {host}\n    enable_script_security\n    \
         dynamic_interfaces\n}}\n"
    );
    for (nr, i) in n.ns.vrrp.iter().enumerate() {
        if check(i).is_err() {
            continue;
        }
        let iface = i.iface.trim();
        // Alla börjar som BACKUP, så att den med högst prioritet väljs och
        // `nopreempt` går att använda.
        let version = if is_v6(i) { "version 3\n    " } else { "" };
        out.push_str(&format!(
            "vrrp_instance VI_{} {{\n    {version}state BACKUP\n    interface {iface}\n    virtual_router_id {}\n    \
             priority {}\n    advert_int {}\n",
            nr + 1,
            i.vrid,
            i.priority,
            i.advert.max(1)
        ));
        if i.nopreempt {
            out.push_str("    nopreempt\n");
        }
        let track = i.track.trim();
        if !track.is_empty() {
            out.push_str(&format!("    track_interface {{\n        {track}\n    }}\n"));
        }
        out.push_str("    virtual_ipaddress {\n");
        for (ip, len) in addresses(i) {
            out.push_str(&format!("        {ip}/{len} dev {iface}\n"));
        }
        out.push_str("    }\n}\n");
    }
    out
}

/// Katalogen för noden.
pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Är `d` katalogen för en nod (`RUN_DIR/<nod>`)? Används av `allow`.
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| iface_name_ok(node) && node != "." && node != "..")
}

/// Skriptet som skriver konfigurationen: `$1` är katalogen, `$2` den
/// base64-kodade konfigurationen.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver nodens keepalived-konfiguration.
set -e
d="$1"
mkdir -p "$d"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
printf '%s' "$2" | base64 -d > "$d/keepalived.conf"
chmod 644 "$d/keepalived.conf"
"#
}

/// Skriptet som startar keepalived inuti nodens namnrymd: `$1` är katalogen.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar keepalived (bara VRRP) i nodens namnrymd.
d="$1"
if ! command -v keepalived >/dev/null 2>&1; then
    echo "Nätlabb: keepalived är inte installerat, ingen redundant gateway startas" | tee -a "$d/keepalived.log" >&2
    exit 0
fi
rm -f "$d/keepalived.pid" "$d/vrrp.pid"
setsid keepalived -n -l -G -P -f "$d/keepalived.conf" -p "$d/keepalived.pid" -r "$d/vrrp.pid" </dev/null >>"$d/keepalived.log" 2>&1 &
i=0
while [ ! -s "$d/keepalived.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: keepalived startade inte" >&2
        tail -n 20 "$d/keepalived.log" >&2
        exit 1
    fi
    sleep 0.1
done
"#
}

/// Skriptet som stoppar nodens keepalived och väntar tills den har gått.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar nodens keepalived.
# När processen startade. Tomt när den är borta. Pid-filen går inte att lita på:
# många program tar bort den strax innan de avslutas, medan porten är upptagen.
born() { sed -n 's/.*) \([^ZX]\) /\1 /p' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }
d="$1"
f="$d/keepalived.pid"
[ -f "$f" ] || exit 0
p=$(head -n 1 "$f" | tr -dc 0-9)
b=$(born "$p")
pkill -F "$f" keepalived || exit 0
i=0
while [ -n "$b" ] && [ "$(born "$p")" = "$b" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        pkill -9 -F "$d/vrrp.pid" keepalived || true
        kill -KILL "$p" 2>/dev/null || true
        break
    fi
    sleep 0.1
done
"#
}

/// Skriptet som läser tillståndet inuti nodens namnrymd: kör keepalived,
/// gränssnittens adresser och de sista loggraderna.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser VRRP-tillståndet i nodens namnrymd.
d="$1"
if [ -f "$d/keepalived.pid" ] && pkill -0 -F "$d/keepalived.pid" keepalived 2>/dev/null; then
    echo kör
else
    echo stoppad
fi
ip -j addr show
echo "--- logg ---"
tail -n 60 "$d/keepalived.log" 2>/dev/null || true
"#
}

fn script_argv(script: &str, name: &str, node: &str) -> Vec<String> {
    ["sh", "-c", script, name, &node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// argv (utan `ip netns exec`) som skriver konfigurationen. Tom = ingen VRRP.
pub fn setup_argv(n: &Node) -> Vec<String> {
    if !enabled(n) {
        return Vec::new();
    }
    let mut a = script_argv(setup_script(), SETUP_NAME, &n.name);
    a.push(base64(&conf(n)));
    a
}

/// argv som startar keepalived (körs i nodens namnrymd).
pub fn start_argv(node: &str) -> Vec<String> {
    script_argv(start_script(), START_NAME, node)
}

/// argv som stoppar nodens keepalived.
pub fn stop_argv(node: &str) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, node)
}

/// argv som läser tillståndet (körs i nodens namnrymd).
pub fn show_argv(node: &str) -> Vec<String> {
    let mut a: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
    a.extend(script_argv(show_script(), SHOW_NAME, node));
    a
}

/// En instans tillstånd i det byggda nätet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Master,
    Backup,
    /// Gränssnittet eller det bevakade gränssnittet är nere.
    Fault,
    /// keepalived kör inte.
    Stopped,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Master => "MASTER",
            State::Backup => "BACKUP",
            State::Fault => "FAULT",
            State::Stopped => "STOPPAD",
        }
    }
}

/// Utskriften från [`show_script`] tolkad.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Ett tillstånd per instans i nodens lista.
    pub states: Vec<State>,
    /// De sista loggraderna.
    pub log: Vec<String>,
}

/// MASTER är den som har den virtuella adressen. Annars säger loggen om
/// instansen är FAULT eller BACKUP.
pub fn parse_status(out: &str, n: &Node) -> Status {
    let mut lines = out.lines();
    let running = lines.next().is_some_and(|l| l.trim() == "kör");
    let links = crate::inspect::parse_links(lines.next().unwrap_or_default()).unwrap_or_default();
    let log: Vec<String> = lines.skip(1).map(String::from).collect();
    let states =
        n.ns.vrrp
            .iter()
            .enumerate()
            .map(|(nr, i)| {
                if !running {
                    return State::Stopped;
                }
                let vip = parse_address(&i.address);
                let has = vip.is_some_and(|(ip, len)| {
                    links.iter().filter(|l| l.name == i.iface.trim()).any(|l| {
                        l.addrs.iter().any(|a| parse_address(a) == Some((ip, len)))
                            || l.link_local.iter().any(|a| a.parse() == Ok(ip))
                    })
                });
                // keepalived skriver "Entering FAULT STATE" vid byten men
                // "entering FAULT state" vid start.
                let mark = format!("(vi_{}) entering ", nr + 1);
                let last = log
                    .iter()
                    .rev()
                    .find_map(|l| l.to_ascii_lowercase().split_once(&mark).map(|x| x.1.to_string()));
                if has {
                    State::Master
                } else if last.is_some_and(|s| s.starts_with("fault")) {
                    State::Fault
                } else {
                    State::Backup
                }
            })
            .collect();
    Status { states, log }
}

/// Raden "startar redundant gateway (VRRP) på r1" för förhandsgranskningen.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == start_script() => {
            Some(format!("startar redundant gateway (VRRP) på {ns}"))
        }
        _ => None,
    }
}

/// En instans på ett gränssnitt som finns, för varningarna.
struct Member<'a> {
    node: &'a Node,
    i: &'a VrrpInstance,
    vip: (IpAddr, u8),
}

/// Varningarna om VRRP.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    let segs = addressing::l2_segments(t);
    // Segmentet för varje nods gränssnitt.
    let mut seg_of: BTreeMap<(NodeId, String), usize> = BTreeMap::new();
    for (nr, s) in segs.iter().enumerate() {
        for &(link, node, vid) in &s.ends {
            let Some(l) = t.link(link) else { continue };
            let Some((me, other)) = l.ends_for(node) else {
                continue;
            };
            let Some(p) = t.placement(me, other) else { continue };
            let name = match vid {
                None => p.ifname.clone(),
                Some(v) => match me.iface.vlans.iter().find(|s| s.vid == v) {
                    Some(s) => s.name(&p.ifname),
                    None => continue,
                },
            };
            seg_of.insert((node, name), nr);
        }
    }
    // Alla riktiga adresser i ritningen.
    let real: Vec<(IpAddr, &str)> = t
        .nodes
        .iter()
        .flat_map(|n| {
            interfaces(t, n)
                .into_iter()
                .flat_map(|(_, a)| a)
                .filter_map(|a| parse_address(&a))
                .map(|(ip, _)| (ip, n.name.as_str()))
        })
        .collect();

    // Per segment och adressfamilj: IPv4 och IPv6 är egna grupper.
    let mut groups: BTreeMap<(usize, bool), Vec<Member>> = BTreeMap::new();
    for n in t.nodes.iter().filter(|n| !n.ns.vrrp.is_empty()) {
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        if !n.creates_netns() {
            warn(format!(
                "VRRP kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        if !installed() {
            warn(format!(
                "keepalived är inte installerat, så VRRP i {name} startas inte. Installera paketet keepalived."
            ));
        }
        if !n.ns.forwarding {
            warn(format!(
                "{name} kör VRRP men vidarebefordrar inte trafik. Slå på vidarebefordran."
            ));
        }
        let own = n.ns.nft.to_ascii_lowercase();
        if own.contains("hook input")
            && own.contains("policy drop")
            && !own.contains("vrrp")
            && !own.contains("112")
        {
            warn(format!(
                "Brandväggsreglerna i {name} stoppar inkommande trafik. Släpp in protokoll vrrp, annars blir alla MASTER."
            ));
        }
        let have = interfaces(t, n);
        for (nr, i) in n.ns.vrrp.iter().enumerate() {
            if let Err(e) = check(i) {
                warn(format!("VRRP {} i {name} utelämnas: {e}", nr + 1));
                continue;
            }
            let iface = i.iface.trim();
            let Some(vip) = parse_address(&i.address) else {
                continue;
            };
            let v6 = vip.0.is_ipv6();
            if n.ns.vrrp[..nr]
                .iter()
                .any(|o| o.iface.trim() == iface && o.vrid == i.vrid && is_v6(o) == v6)
            {
                warn(format!("{name} har VRRP-id {} två gånger på {iface}.", i.vrid));
            }
            let track = i.track.trim();
            if !track.is_empty() {
                if !have.iter().any(|(x, _)| x == track) {
                    warn(format!(
                        "VRRP i {name} bevakar gränssnittet \"{track}\", som inte finns, så routern blir FAULT."
                    ));
                } else if track == iface {
                    warn(format!(
                        "VRRP i {name} bevakar sitt eget gränssnitt {iface}. Det görs alltid; bevaka upplänken i stället."
                    ));
                }
            }
            let Some((_, addrs)) = have.iter().find(|(x, _)| x == iface) else {
                warn(format!(
                    "VRRP i {name} pekar på gränssnittet \"{iface}\", som inte finns."
                ));
                continue;
            };
            let inside = addrs
                .iter()
                .filter_map(|a| parse_address(a))
                .any(|(ip, len)| len == vip.1 && same_net(ip, vip.0, len));
            if matches!(vip.0, IpAddr::V6(x) if is_link_local(x)) {
                warn(format!(
                    "Den virtuella adressen {} i {name} är länklokal och går inte att ange som IPv6-gateway. Skriv en vanlig adress, så läggs den länklokala till av sig själv.",
                    vip.0
                ));
            } else if !inside {
                warn(format!(
                    "Den virtuella adressen {}/{} ligger inte i samma nät (med samma prefix) som {iface} i {name}.",
                    vip.0, vip.1
                ));
            }
            if let Some((_, owner)) = real.iter().find(|(ip, _)| *ip == vip.0) {
                warn(format!(
                    "Den virtuella adressen {} i {name} används redan av {owner}. Välj en ledig adress.",
                    vip.0
                ));
            }
            if in_dhcp_pool(t, vip.0) {
                warn(format!(
                    "Den virtuella adressen {} i {name} ligger i en DHCP-pool.",
                    vip.0
                ));
            }
            if let Some(&seg) = seg_of.get(&(n.id, iface.to_string())) {
                groups
                    .entry((seg, v6))
                    .or_default()
                    .push(Member { node: n, i, vip });
            }
        }
    }

    for members in groups.values() {
        let mut seen: HashSet<u8> = HashSet::new();
        for (nr, m) in members.iter().enumerate() {
            let (name, id) = (&m.node.name, m.i.vrid);
            // Samma adress med olika id ger två MASTER.
            if let Some(o) = members[..nr]
                .iter()
                .find(|o| o.vip.0 == m.vip.0 && o.i.vrid != id)
            {
                out.push((
                    m.node.id,
                    format!(
                        "{} och {name} har adressen {} med olika VRRP-id ({} och {id}), så båda blir MASTER.",
                        o.node.name, m.vip.0, o.i.vrid
                    ),
                ));
            }
            if !seen.insert(id) {
                continue;
            }
            let group: Vec<&Member> = members.iter().filter(|o| o.i.vrid == id).collect();
            if group.iter().all(|o| o.node.id == m.node.id) {
                if !members
                    .iter()
                    .any(|o| o.node.id != m.node.id && o.vip.0 == m.vip.0)
                {
                    out.push((
                        m.node.id,
                        format!("{name} är ensam i VRRP-grupp {id}, så ingen tar över om den går ner."),
                    ));
                }
                continue;
            }
            for (k, o) in group.iter().enumerate().skip(1) {
                let first = group[0];
                if o.vip != first.vip {
                    out.push((
                        o.node.id,
                        format!(
                            "{} och {} har VRRP-id {id} men olika virtuella adresser ({} och {}).",
                            first.node.name, o.node.name, first.vip.0, o.vip.0
                        ),
                    ));
                }
                if o.i.advert.max(1) != first.i.advert.max(1) {
                    out.push((
                        o.node.id,
                        format!(
                            "{} och {} har olika annonseringstid i VRRP-grupp {id}.",
                            first.node.name, o.node.name
                        ),
                    ));
                }
                if let Some(same) = group[..k].iter().find(|x| x.i.priority == o.i.priority) {
                    out.push((
                        o.node.id,
                        format!(
                            "{} och {} har samma prioritet ({}) i VRRP-grupp {id}. Ge dem olika, så att det går att förutse vem som blir MASTER.",
                            same.node.name, o.node.name, o.i.priority
                        ),
                    ));
                }
            }
        }
    }
    out
}

/// Ligger adresserna i samma nät med `len` bitars prefix?
fn same_net(a: IpAddr, b: IpAddr, len: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
            u32::from(a) & m == u32::from(b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0);
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    }
}

/// Ligger adressen i en DHCP-pool (IPv4) eller en DHCPv6-pool?
fn in_dhcp_pool(t: &Topology, ip: IpAddr) -> bool {
    let inside = |start: &str, end: &str| match (start.trim().parse::<IpAddr>(), end.trim().parse::<IpAddr>())
    {
        (Ok(a), Ok(b)) => a.is_ipv4() == ip.is_ipv4() && (a..=b).contains(&ip),
        _ => false,
    };
    t.nodes.iter().any(|n| {
        n.ns.dhcp_servers
            .iter()
            .any(|s| inside(&s.pool_start, &s.pool_end))
            || n.ns
                .ra
                .iter()
                .any(|r| r.dhcp6 && inside(&r.pool_start, &r.pool_end))
    })
}

/// Finns keepalived på datorn?
pub fn installed() -> bool {
    crate::deps::find_in_path("keepalived").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    /// r1 och r2 på samma switch.
    fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let mut ids = Vec::new();
        for (name, addr, prio) in [("r1", "10.0.0.2/24", 150), ("r2", "10.0.0.3/24", 100)] {
            let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
            let l = t.add_link(sw, r);
            let l = t.link_mut(l).unwrap();
            l.a.iface.name = format!("v-{name}");
            l.b.iface.name = "eth0".into();
            l.b.iface.addrs = vec![addr.into()];
            let n = t.node_mut(r).unwrap();
            n.name = name.into();
            n.ns.forwarding = true;
            n.ns.vrrp = vec![VrrpInstance {
                vrid: 10,
                priority: prio,
                address: "10.0.0.254/24".into(),
                ..VrrpInstance::default()
            }];
            ids.push(r);
        }
        (t, ids[0], ids[1])
    }

    fn texts(t: &Topology) -> String {
        problems(t)
            .into_iter()
            .map(|p| p.1)
            .filter(|p| !p.contains("inte installerat"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn konfigurationen_har_falten() {
        let (mut t, r1, _) = lab();
        let i = &mut t.node_mut(r1).unwrap().ns.vrrp[0];
        i.nopreempt = true;
        i.advert = 2;
        i.track = "eth1".into();
        assert_eq!(
            conf(t.node(r1).unwrap()),
            "# Nätlabb: VRRP på r1.\nglobal_defs {\n    router_id r1\n    enable_script_security\n    \
             dynamic_interfaces\n}\nvrrp_instance VI_1 {\n    state BACKUP\n    interface eth0\n    \
             virtual_router_id 10\n    priority 150\n    advert_int 2\n    nopreempt\n    \
             track_interface {\n        eth1\n    }\n    virtual_ipaddress {\n        \
             10.0.0.254/24 dev eth0\n    }\n}\n"
        );
    }

    #[test]
    fn fri_text_blir_aldrig_konfigurationsrader() {
        let (mut t, r1, _) = lab();
        let v = &mut t.node_mut(r1).unwrap().ns.vrrp;
        for bad in ["eth0\n}", "10.0.0.1/24\nnotify /bin/sh"] {
            v.push(VrrpInstance {
                iface: bad.into(),
                address: bad.into(),
                track: bad.into(),
                ..VrrpInstance::default()
            });
        }
        let c = conf(t.node(r1).unwrap());
        assert!(
            !c.contains("notify") && c.matches("vrrp_instance").count() == 1,
            "{c}"
        );
        assert!(texts(&t).contains("utelämnas"));
    }

    #[test]
    fn riktigt_par_varnas_inte() {
        let (t, _, _) = lab();
        assert_eq!(texts(&t), "");
    }

    #[test]
    fn varningar_for_grupp_adress_och_prioritet() {
        let (mut t, r1, r2) = lab();
        t.node_mut(r2).unwrap().ns.vrrp[0].priority = 150;
        t.node_mut(r2).unwrap().ns.vrrp[0].address = "10.0.0.253/24".into();
        let all = texts(&t);
        assert!(all.contains("samma prioritet (150)"), "{all}");
        assert!(all.contains("olika virtuella adresser"), "{all}");

        let (mut t, _, r2) = lab();
        t.node_mut(r2).unwrap().ns.vrrp[0].vrid = 11;
        let all = texts(&t);
        assert!(all.contains("olika VRRP-id (10 och 11)"), "{all}");

        let (mut t2, _, r2) = lab();
        t2.node_mut(r2).unwrap().ns.vrrp.clear();
        assert!(texts(&t2).contains("ensam i VRRP-grupp 10"));

        t.node_mut(r1).unwrap().ns.vrrp[0].address = "10.0.0.3/24".into();
        assert!(texts(&t).contains("används redan av r2"));
        t.node_mut(r1).unwrap().ns.vrrp[0].address = "10.9.0.1/24".into();
        assert!(texts(&t).contains("inte i samma nät"));
        t.node_mut(r1).unwrap().ns.vrrp[0].iface = "eth9".into();
        assert!(texts(&t).contains("som inte finns"));
    }

    #[test]
    fn tillstandet_lases_ur_adresser_och_logg() {
        let (mut t, r1, _) = lab();
        let v = &mut t.node_mut(r1).unwrap().ns.vrrp;
        let mut second = v[0].clone();
        second.vrid = 11;
        second.address = "10.0.0.253/24".into();
        v.push(second);
        let out = "kör\n[{\"ifname\":\"eth0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"10.0.0.254\",\
                   \"prefixlen\":24}]}]\n--- logg ---\nx: (VI_2) Entering BACKUP STATE (init)\n\
                   x: (VI_2) entering FAULT state\n";
        let n = t.node(r1).unwrap();
        let s = parse_status(out, n);
        assert_eq!(s.states, [State::Master, State::Fault]);
        assert_eq!(s.log.len(), 2);
        let s = parse_status(&out.replacen("kör", "stoppad", 1), n);
        assert_eq!(s.states, [State::Stopped, State::Stopped]);
    }

    #[test]
    fn utan_vrrp_blir_det_inga_kommandon_och_inga_falt() {
        let mut t = Topology::default();
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        assert!(setup_argv(t.node(r).unwrap()).is_empty());
        assert!(!serde_json::to_string(&t).unwrap().contains("vrrp"));
    }

    #[test]
    fn falten_sparas_och_laddas() {
        let (t, _, _) = lab();
        let s = serde_json::to_string(&t).unwrap();
        assert!(!s.contains("nopreempt") && !s.contains("\"track\""));
        assert_eq!(serde_json::from_str::<Topology>(&s).unwrap(), t);
    }

    /// Paret med en IPv6-grupp bredvid IPv4-gruppen, med samma VRRP-id.
    fn dual() -> (Topology, NodeId, NodeId) {
        let (mut t, r1, r2) = lab();
        for (id, host) in [(r1, 2), (r2, 3)] {
            let l = t.links.iter_mut().find(|l| l.b.node == id).unwrap();
            l.b.iface.addrs.push(format!("fd00::{host}/64"));
            let n = t.node_mut(id).unwrap();
            n.ns.disable_ipv6 = false;
            let mut v = n.ns.vrrp[0].clone();
            v.address = "fd00::254/64".into();
            n.ns.vrrp.push(v);
        }
        (t, r1, r2)
    }

    #[test]
    fn ipv6_instansen_ar_vrrpv3_med_en_lanklokal_forst() {
        let (t, r1, _) = dual();
        assert_eq!(texts(&t), "");
        let c = conf(t.node(r1).unwrap());
        assert!(
            c.contains(
                "vrrp_instance VI_2 {\n    version 3\n    state BACKUP\n    interface eth0\n    \
                 virtual_router_id 10\n    priority 150\n    advert_int 1\n    virtual_ipaddress {\n        \
                 fe80::200:5eff:fe00:20a/64 dev eth0\n        fd00::254/64 dev eth0\n    }\n}\n"
            ),
            "{c}"
        );
        assert_eq!(c.matches("version 3").count(), 1);
        assert_eq!(virtual_addrs(t.node(r1).unwrap(), "eth0").len(), 3);
    }

    #[test]
    fn vagsparningen_ger_ipv6_adressen_till_master() {
        let (t, r1, r2) = dual();
        let owner = |t: &Topology| crate::pathtrace::resolve_target(t, "fd00::254").unwrap().1;
        assert_eq!(owner(&t), Some(r1));
        let mut t = t;
        t.node_mut(r2).unwrap().ns.vrrp[1].priority = 200;
        assert_eq!(owner(&t), Some(r2));
    }

    #[test]
    fn varningar_for_ipv6_adresser() {
        let (mut t, r1, r2) = dual();
        t.node_mut(r2).unwrap().ns.vrrp[1].priority = 150;
        assert!(texts(&t).contains("samma prioritet"), "{}", texts(&t));
        t.node_mut(r1).unwrap().ns.vrrp[1].address = "fe80::1/64".into();
        assert!(texts(&t).contains("går inte att ange som IPv6-gateway"));
        t.node_mut(r1).unwrap().ns.vrrp[1].address = "fd00:9::254/64".into();
        assert!(texts(&t).contains("inte i samma nät"));
        t.node_mut(r1).unwrap().ns.vrrp[1].address = "fd00::3/64".into();
        assert!(texts(&t).contains("används redan av r2"));
    }

    #[test]
    fn ipv6_tillstandet_lases_ur_adresserna() {
        let (t, r1, _) = dual();
        let out = "kör\n[{\"ifname\":\"eth0\",\"addr_info\":[{\"family\":\"inet6\",\"local\":\"fd00::254\",\
                   \"prefixlen\":64,\"scope\":\"global\"}]}]\n--- logg ---\n";
        let s = parse_status(out, t.node(r1).unwrap());
        assert_eq!(s.states, [State::Backup, State::Master]);
    }
}
