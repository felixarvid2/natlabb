//! Dynamisk routing med FRR: OSPF, BGP och RIP på routrar (och andra noder med
//! egen namnrymd).
//!
//! Nätlabb startar `zebra` och de demoner noden behöver (`ospfd`, `bgpd`,
//! `ripd`) direkt i nodens namnrymd, inte via
//! `frrinit.sh`. Varje nod får en egen katalog, så att flera routrar och
//! värdens egen FRR inte krockar:
//!
//! ```text
//! /run/natlabb/frr/<nod>/
//!     zebra.conf, ospfd.conf   konfigurationen (även bgpd och ripd)
//!     zebra.pid, ospfd.pid     pid-filerna som stoppet läser
//!     zebra.log, ospfd.log     loggarna
//!     zserv.api                zebras socket
//!     zebra.vty, ospfd.vty     vtysh-socketarna
//!     state/                   visas för demonerna som /run/frr
//!     error.log                utskrifter vid start
//! ```
//!
//! Demonerna skriver ibland filer i `/run/frr` (ospfd sparar sitt tillstånd för
//! omstart) och i `/var/tmp/frr`. De körs därför i en egen mountnamnrymd där
//! de katalogerna är bindningar mot `state/`, så att värdens FRR aldrig rörs.
//!
//! Rutterna får `proto ospf`, `bgp` eller `rip` och metrik 20 i kärnan. Planens egna
//! statiska rutter (`proto static`, metrik 0) ligger därför kvar och går före.
//! Planen tar aldrig bort rutter med `flush` eller `del`, och `zebra` tar bort
//! sina egna rutter när den stoppas.
//!
//! [`Routing`] har en del per protokoll, med en konfigurationsfil och en demon
//! var i [`DAEMONS`].

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, Topology};
use crate::services::base64;

/// Mappen för nodernas FRR-kataloger.
pub const RUN_DIR: &str = "/run/natlabb/frr";
/// Demonerna Nätlabb får starta. `zebra` måste stå först.
pub const DAEMONS: [&str; 4] = ["zebra", "ospfd", "bgpd", "ripd"];
/// `$0` i skriptet som skriver konfigurationen, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-frr";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-frr-start";
/// `$0` i stoppskriptet.
pub const STOP_NAME: &str = "natlabb-frr-stop";
/// `$0` i skripten som läser grannar och sessioner.
pub const SHOW_NAME: &str = "natlabb-frr-show";
/// Katalogerna där distributionerna lägger FRR:s demoner.
pub const PROGRAM_DIRS: [&str; 2] = ["/usr/lib/frr", "/usr/libexec/frr"];

/// Dynamisk routing i en nod, ett fält per protokoll.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Routing {
    /// OSPF version 2. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<Ospf>,
    /// BGP. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<Bgp>,
    /// RIP version 2. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip: Option<Rip>,
}

impl Routing {
    /// Är inget protokoll påslaget?
    pub fn is_empty(&self) -> bool {
        self.ospf.is_none() && self.bgp.is_none() && self.rip.is_none()
    }

    /// De påslagna protokollens namn, t.ex. `OSPF, BGP`.
    pub fn labels(&self) -> String {
        [
            self.ospf.is_some().then_some("OSPF"),
            self.bgp.is_some().then_some("BGP"),
            self.rip.is_some().then_some("RIP"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
    }
}

/// OSPF-inställningarna för en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Ospf {
    /// Router-id, t.ex. `1.1.1.1`. Tomt = nodens högsta adress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router_id: String,
    /// Gränssnitten som deltar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<OspfIface>,
    /// Annonsera nodens standardrutt till grannarna
    /// (`default-information originate`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_originate: bool,
    /// Sekunder mellan hello-paketen. Dead-tiden blir fyra gånger så lång.
    /// 0 = OSPF:s standard (10 och 40 sekunder). Grannar måste ha samma värde.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hello: u16,
}

/// Ett gränssnitt som deltar i OSPF.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct OspfIface {
    /// T.ex. `eth0` eller `eth0.10`.
    pub iface: String,
    /// Area, som tal (`0`) eller med punkter (`0.0.0.0`). Tom = 0.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub area: String,
    /// Kostnaden för gränssnittet. 0 = räknas ut av OSPF.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cost: u16,
    /// Nätet annonseras, men inga grannar söks på gränssnittet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
}

/// BGP-inställningarna för en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Bgp {
    /// Det egna AS-numret, 1 eller större.
    #[serde(default)]
    pub asn: u32,
    /// Router-id. Tomt = nodens högsta adress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub neighbors: Vec<BgpNeighbor>,
    /// Nät som annonseras, t.ex. `10.1.0.0/24`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Annonsera de anslutna näten.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Annonsera rutterna som OSPF gett.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_ospf: bool,
}

/// En BGP-granne. Samma AS som det egna ger iBGP, annars eBGP.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct BgpNeighbor {
    /// Grannens IPv4-adress.
    pub address: String,
    /// Grannens AS-nummer.
    pub remote_as: u32,
    /// Sätt den egna adressen som nästa hopp i det som skickas hit (behövs
    /// oftast mot iBGP-grannar).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_hop_self: bool,
}

/// RIP-inställningarna för en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Rip {
    /// Gränssnitten som deltar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<RipIface>,
    /// Sekunder mellan uppdateringarna. En rutt förfaller efter sex gånger så
    /// lång tid. 0 = RIP:s standard (30 s).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub update: u16,
}

/// Ett gränssnitt som deltar i RIP.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct RipIface {
    pub iface: String,
    /// Nätet annonseras, men inga uppdateringar skickas här.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
}

/// `a.b.c.d/len` som (nätadress, prefix). `None` om det inte går att tolka.
pub fn prefix_of(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
    (len <= 32).then(|| (Ipv4Addr::from(u32::from(ip) & mask), len))
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

/// Arean i punktform. Tom = `0.0.0.0`, `None` om den inte går att tolka.
pub fn area_of(s: &str) -> Option<Ipv4Addr> {
    let s = s.trim();
    if s.is_empty() {
        return Some(Ipv4Addr::UNSPECIFIED);
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        return s.parse::<u32>().ok().map(Ipv4Addr::from);
    }
    s.parse().ok()
}

/// Kör noden någon routingdemon?
pub fn enabled(n: &Node) -> bool {
    n.creates_netns() && !n.ns.routing.is_empty()
}

/// Nodens gränssnitt (även VLAN-undergränssnitt) med sina adresser.
pub fn interfaces(t: &Topology, n: &Node) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for l in t.links_of(n.id) {
        let Some((me, other)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(p) = t.placement(me, other) else { continue };
        out.push((p.ifname.clone(), me.iface.addrs.clone()));
        for sub in &me.iface.vlans {
            out.push((sub.name(&p.ifname), sub.addrs.clone()));
        }
    }
    out
}

/// Den högsta IPv4-adressen på nodens gränssnitt.
fn highest_addr(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    interfaces(t, n)
        .iter()
        .flat_map(|(_, addrs)| addrs.iter())
        .filter_map(|a| a.trim().split('/').next()?.parse().ok())
        .max()
}

/// Det angivna router-id:t, annars nodens högsta adress. `None` om noden
/// varken har ett giltigt id eller någon adress.
fn chosen_id(t: &Topology, n: &Node, id: &str) -> Option<Ipv4Addr> {
    let id = id.trim();
    if id.is_empty() {
        highest_addr(t, n)
    } else {
        id.parse().ok()
    }
}

/// Router-id som skrivs i OSPF-konfigurationen.
pub fn router_id(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    chosen_id(t, n, &n.ns.routing.ospf.as_ref()?.router_id)
}

/// Router-id som skrivs i BGP-konfigurationen.
pub fn bgp_router_id(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    chosen_id(t, n, &n.ns.routing.bgp.as_ref()?.router_id)
}

/// Får gränssnittsnamnet stå i konfigurationen?
pub fn iface_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '@' | ':'))
}

/// Nodens namn utan tecken som FRR inte tar som `hostname`.
fn host_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect()
}

/// `ospfd.conf`. Bara värden som går att tolka skrivs, så att labbfilens text
/// aldrig blir egna konfigurationsrader.
pub fn ospfd_conf(t: &Topology, n: &Node, o: &Ospf) -> String {
    let mut out = format!(
        "! Nätlabb: OSPF på {name}.\nhostname {name}\n",
        name = host_name(&n.name)
    );
    for i in &o.ifaces {
        let name = i.iface.trim();
        let Some(area) = area_of(&i.area) else { continue };
        if !iface_name_ok(name) {
            continue;
        }
        out.push_str(&format!("interface {name}\n ip ospf area {area}\n"));
        if i.cost > 0 {
            out.push_str(&format!(" ip ospf cost {}\n", i.cost));
        }
        if o.hello > 0 {
            out.push_str(&format!(
                " ip ospf hello-interval {}\n ip ospf dead-interval {}\n",
                o.hello,
                u32::from(o.hello) * 4
            ));
        }
        if i.passive {
            out.push_str(" ip ospf passive\n");
        }
        out.push_str("exit\n");
    }
    out.push_str("router ospf\n");
    if let Some(id) = router_id(t, n) {
        out.push_str(&format!(" ospf router-id {id}\n"));
    }
    if o.default_originate {
        out.push_str(" default-information originate\n");
    }
    out.push_str("exit\n");
    out
}

/// `bgpd.conf`. Policykravet för eBGP är avstängt, så att grannar utan
/// route-map utbyter rutter, och `network` annonseras även utan egen rutt.
pub fn bgpd_conf(t: &Topology, n: &Node, b: &Bgp) -> String {
    let mut out = format!(
        "! Nätlabb: BGP på {name}.\nhostname {name}\n",
        name = host_name(&n.name)
    );
    if b.asn == 0 {
        return out;
    }
    out.push_str(&format!("router bgp {}\n", b.asn));
    if let Some(id) = bgp_router_id(t, n) {
        out.push_str(&format!(" bgp router-id {id}\n"));
    }
    out.push_str(" no bgp ebgp-requires-policy\n no bgp network import-check\n");
    let neighbors: Vec<(Ipv4Addr, &BgpNeighbor)> = b
        .neighbors
        .iter()
        .filter(|x| x.remote_as > 0)
        .filter_map(|x| Some((x.address.trim().parse().ok()?, x)))
        .collect();
    for (a, x) in &neighbors {
        // Standarden är två minuter mellan försöken.
        out.push_str(&format!(
            " neighbor {a} remote-as {}\n neighbor {a} timers connect 5\n",
            x.remote_as
        ));
    }
    out.push_str(" address-family ipv4 unicast\n");
    for (net, len) in b.networks.iter().filter_map(|x| prefix_of(x)) {
        out.push_str(&format!("  network {net}/{len}\n"));
    }
    if b.redistribute_connected {
        out.push_str("  redistribute connected\n");
    }
    if b.redistribute_ospf {
        out.push_str("  redistribute ospf\n");
    }
    for (a, x) in &neighbors {
        if x.next_hop_self {
            out.push_str(&format!("  neighbor {a} next-hop-self\n"));
        }
    }
    out.push_str(" exit-address-family\nexit\n");
    out
}

/// `ripd.conf`, RIP version 2 på de valda gränssnitten.
pub fn ripd_conf(n: &Node, r: &Rip) -> String {
    let mut out = format!(
        "! Nätlabb: RIP på {name}.\nhostname {name}\nrouter rip\n version 2\n",
        name = host_name(&n.name)
    );
    for i in &r.ifaces {
        let name = i.iface.trim();
        if !iface_name_ok(name) {
            continue;
        }
        out.push_str(&format!(" network {name}\n"));
        if i.passive {
            out.push_str(&format!(" passive-interface {name}\n"));
        }
    }
    if r.update > 0 {
        let u = u32::from(r.update);
        out.push_str(&format!(" timers basic {u} {} {}\n", u * 6, u * 4));
    }
    out.push_str("exit\n");
    out
}

/// Demonerna som noden behöver, med sina konfigurationsfiler. Tom = ingen
/// routing. `zebra` står först.
pub fn configs(t: &Topology, n: &Node) -> Vec<(&'static str, String)> {
    if !enabled(n) {
        return Vec::new();
    }
    let zebra = format!(
        "! Nätlabb: zebra på {name}.\nhostname {name}\n",
        name = host_name(&n.name)
    );
    let mut out = vec![("zebra", zebra)];
    if let Some(o) = &n.ns.routing.ospf {
        out.push(("ospfd", ospfd_conf(t, n, o)));
    }
    if let Some(b) = &n.ns.routing.bgp {
        out.push(("bgpd", bgpd_conf(t, n, b)));
    }
    if let Some(r) = &n.ns.routing.rip {
        out.push(("ripd", ripd_conf(n, r)));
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

/// Skriptet som skriver konfigurationen: `$1` är katalogen, därefter par av
/// demonnamn och base64-kodad konfiguration.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver nodens FRR-konfiguration.
set -e
d="$1"
shift
mkdir -p "$d/state"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/$1.conf"
    chmod 644 "$d/$1.conf"
    shift 2
done
# FRR byter till användaren frr och måste få skriva sina filer här.
if id frr >/dev/null 2>&1; then
    chown frr:frr "$d" "$d/state"
fi
"#
}

/// Skriptet som startar demonerna inuti nodens namnrymd: `$1` är katalogen,
/// därefter demonerna i den ordning de startas.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar FRR:s demoner i nodens namnrymd.
set -e
d="$1"
shift
for bin in /usr/lib/frr /usr/libexec/frr; do
    [ -x "$bin/zebra" ] && break
done
if [ ! -x "$bin/zebra" ]; then
    echo "Nätlabb: FRR är inte installerat, ingen dynamisk routing startas" | tee -a "$d/error.log" >&2
    exit 0
fi
# Saknas en demon startas inte heller de andra.
for x in "$@"; do
    if [ ! -x "$bin/$x" ]; then
        echo "Nätlabb: $x saknas, ingen dynamisk routing startas" | tee -a "$d/error.log" >&2
        exit 0
    fi
done
# Egen mountnamnrymd: det demonerna skriver i /run/frr och /var/tmp/frr
# hamnar i nodens katalog och inte hos värdens FRR.
exec unshare -m --propagation private sh -c '
set -e
d="$1"
bin="$2"
shift 2
for dir in /run/frr /var/tmp/frr; do
    if [ -d "$dir" ]; then mount --bind "$d/state" "$dir"; fi
done
for x in "$@"; do
    "$bin/$x" -d -f "$d/$x.conf" -i "$d/$x.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 --log "file:$d/$x.log" </dev/null >>"$d/error.log" 2>&1
done
' frr "$d" "$bin" "$@"
"#
}

/// Skriptet som stoppar nodens demoner och väntar tills de har gått. `zebra`
/// stoppas sist; den tar då bort de inlärda rutterna ur kärnan.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar nodens FRR-demoner.
d="$1"
[ -d "$d" ] || exit 0
stop() {
    f="$d/$1.pid"
    [ -f "$f" ] || return 0
    pkill -F "$f" "$1" || return 0
    i=0
    while pkill -0 -F "$f" "$1" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -ge 100 ]; then
            pkill -9 -F "$f" "$1" || true
            break
        fi
        sleep 0.1
    done
}
for f in "$d"/*.pid; do
    x="${f##*/}"
    x="${x%.pid}"
    if [ "$x" != zebra ]; then stop "$x"; fi
done
stop zebra
"#
}

/// Skriptet som frågar nodens `ospfd` om grannarna: `$1` är katalogen.
pub fn neighbors_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser OSPF-grannarna från nodens ospfd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ip ospf neighbor json"
"#
}

/// Skriptet som frågar nodens `bgpd` om sessionerna: `$1` är katalogen.
pub fn bgp_summary_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser BGP-sessionerna från nodens bgpd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show bgp summary json"
"#
}

/// Skriptet som frågar nodens `ripd` om läget: `$1` är katalogen.
pub fn rip_status_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser RIP-läget från nodens ripd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ip rip status"
"#
}

fn script_argv(script: &str, name: &str, node: &str) -> Vec<String> {
    ["sh", "-c", script, name, &node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// argv (utan `ip netns exec`) som skriver konfigurationen. Tom = ingen routing.
pub fn setup_argv(t: &Topology, n: &Node) -> Vec<String> {
    let files = configs(t, n);
    if files.is_empty() {
        return Vec::new();
    }
    let mut a = script_argv(setup_script(), SETUP_NAME, &n.name);
    for (daemon, conf) in files {
        a.push(daemon.to_string());
        a.push(base64(&conf));
    }
    a
}

/// argv som startar demonerna (körs i nodens namnrymd). Tom = ingen routing.
pub fn start_argv(t: &Topology, n: &Node) -> Vec<String> {
    let files = configs(t, n);
    if files.is_empty() {
        return Vec::new();
    }
    let mut a = script_argv(start_script(), START_NAME, &n.name);
    a.extend(files.iter().map(|(d, _)| d.to_string()));
    a
}

/// argv som stoppar nodens demoner.
pub fn stop_argv(node: &str) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, node)
}

/// argv som läser OSPF-grannarna. `vtysh` når demonen via socketen i nodens
/// katalog, så kommandot behöver inte köras i namnrymden.
pub fn neighbors_argv(node: &str) -> Vec<String> {
    script_argv(neighbors_script(), SHOW_NAME, node)
}

/// argv som läser BGP-sessionerna.
pub fn bgp_summary_argv(node: &str) -> Vec<String> {
    script_argv(bgp_summary_script(), SHOW_NAME, node)
}

/// argv som läser RIP-läget.
pub fn rip_status_argv(node: &str) -> Vec<String> {
    script_argv(rip_status_script(), SHOW_NAME, node)
}

/// En BGP-session enligt `show bgp summary json`.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct BgpPeer {
    pub address: String,
    pub remote_as: u64,
    /// `Established` när sessionen är uppe, annars t.ex. `Active` eller `Idle`.
    pub state: String,
    pub uptime: String,
    /// Antal mottagna nät.
    pub prefixes: u64,
}

/// Tolkar `show bgp summary json`.
pub fn parse_bgp_summary(out: &str) -> Vec<BgpPeer> {
    let Some(v) = json_in(out) else {
        return Vec::new();
    };
    let mut list: Vec<BgpPeer> = v["ipv4Unicast"]["peers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(address, e)| BgpPeer {
            address: address.clone(),
            remote_as: e["remoteAs"].as_u64().unwrap_or_default(),
            state: e["state"].as_str().unwrap_or_default().to_string(),
            uptime: e["peerUptime"].as_str().unwrap_or_default().to_string(),
            prefixes: e["pfxRcd"].as_u64().unwrap_or_default(),
        })
        .collect();
    list.sort_by(|a, b| a.address.cmp(&b.address));
    list
}

/// En RIP-granne: en router vars uppdateringar har tagits emot.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct RipSource {
    pub address: String,
    /// Tid sedan den senaste uppdateringen.
    pub last_update: String,
}

/// Grannarna under "Routing Information Sources" i `show ip rip status`.
pub fn parse_rip_status(out: &str) -> Vec<RipSource> {
    out.lines()
        .skip_while(|l| !l.contains("Routing Information Sources"))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.first()?.parse::<Ipv4Addr>().ok()?;
            Some(RipSource {
                address: f[0].to_string(),
                last_update: f.last()?.to_string(),
            })
        })
        .collect()
}

fn json_in(out: &str) -> Option<serde_json::Value> {
    serde_json::from_str(&out[out.find('{')?..]).ok()
}

/// En OSPF-granne enligt `show ip ospf neighbor json`.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub router_id: String,
    /// T.ex. `Full/DR`.
    pub state: String,
    /// Grannens adress.
    pub address: String,
    /// Det egna gränssnittet.
    pub iface: String,
}

/// Tolkar `show ip ospf neighbor json`. Text före JSON (varningar från
/// `vtysh`) hoppas över.
pub fn parse_neighbors(out: &str) -> Vec<Neighbor> {
    let Some(v) = json_in(out) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for (router_id, entries) in v["neighbors"].as_object().into_iter().flatten() {
        for e in entries.as_array().into_iter().flatten() {
            // FRR 8 och 10 har olika namn på en del fält.
            let get = |keys: [&str; 2]| {
                keys.iter()
                    .find_map(|k| e[k].as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let iface = get(["ifaceName", "interface"]);
            list.push(Neighbor {
                router_id: router_id.clone(),
                state: get(["nbrState", "state"]),
                address: get(["ifaceAddress", "address"]),
                iface: iface.split(':').next().unwrap_or_default().to_string(),
            });
        }
    }
    list.sort_by(|a, b| (&a.iface, &a.router_id).cmp(&(&b.iface, &b.router_id)));
    list
}

/// OSPF med alla nodens gränssnitt som har en adress, det OSPF får när det
/// slås på.
pub fn defaults(t: &Topology, n: &Node) -> Ospf {
    Ospf {
        ifaces: interfaces(t, n)
            .into_iter()
            .filter(|(name, addrs)| iface_name_ok(name) && addrs.iter().any(|a| !a.trim().is_empty()))
            .map(|(iface, _)| OspfIface {
                iface,
                ..OspfIface::default()
            })
            .collect(),
        ..Ospf::default()
    }
}

/// Det BGP får när det slås på. Grannar och nät anger användaren själv.
pub fn bgp_defaults() -> Bgp {
    Bgp {
        asn: 65001,
        ..Bgp::default()
    }
}

/// RIP med alla nodens gränssnitt som har en adress.
pub fn rip_defaults(t: &Topology, n: &Node) -> Rip {
    Rip {
        ifaces: defaults(t, n)
            .ifaces
            .into_iter()
            .map(|i| RipIface {
                iface: i.iface,
                passive: false,
            })
            .collect(),
        ..Rip::default()
    }
}

/// Protokollen i demonlistan, för förhandsgranskningen.
fn protocols(daemons: &[&str]) -> String {
    daemons
        .iter()
        .filter_map(|d| match *d {
            "ospfd" => Some("OSPF"),
            "bgpd" => Some("BGP"),
            "ripd" => Some("RIP"),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Raden "startar dynamisk routing (OSPF) på r1" för förhandsgranskningen.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, _, _, daemons @ ..] if *script == start_script() => {
            Some(format!(
                "startar dynamisk routing ({}) på {ns}",
                protocols(daemons)
            ))
        }
        _ => None,
    }
}

/// Ett aktivt OSPF-gränssnitt: nod, area och hello-tid.
type End = (NodeId, Ipv4Addr, u16);

/// Varningarna om routingen: det som inte skrivs till FRR, router-id som
/// delas, grannar som inte kan bli grannar och gränssnitt som saknas.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    // Router-id och vem som har det.
    let mut ids: Vec<(Ipv4Addr, &str)> = Vec::new();
    // Aktiva OSPF-gränssnitt per nät, och de passiva.
    let mut nets: BTreeMap<(u32, u8), Vec<End>> = BTreeMap::new();
    let mut passive: Vec<(NodeId, (u32, u8), String)> = Vec::new();
    for n in &t.nodes {
        if n.ns.routing.is_empty() {
            continue;
        }
        let name = &n.name;
        let labels = n.ns.routing.labels();
        let mut warn = |m: String| out.push((n.id, m));
        if !n.creates_netns() {
            warn(format!(
                "{labels} kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        let used: Vec<&str> = configs(t, n).iter().map(|c| c.0).collect();
        if !installed(&used) {
            warn(format!(
                "FRR är inte installerat, så {labels} i {name} startas inte. Installera paketet frr."
            ));
        }
        if !n.ns.forwarding {
            warn(format!(
                "{name} kör {labels} men vidarebefordrar inte trafik. Slå på vidarebefordran."
            ));
        }
        let Some(o) = &n.ns.routing.ospf else { continue };
        let id = o.router_id.trim();
        if !id.is_empty() && id.parse::<Ipv4Addr>().is_err() {
            warn(format!(
                "Router-id \"{id}\" i {name} är ingen IPv4-adress, så FRR väljer ett själv."
            ));
        }
        if let Some(id) = router_id(t, n) {
            if let Some((_, other)) = ids.iter().find(|(x, _)| *x == id) {
                warn(format!(
                    "{name} och {other} har samma router-id ({id}). Ge dem olika."
                ));
            }
            ids.push((id, name));
        }
        if o.ifaces.is_empty() {
            warn(format!(
                "OSPF i {name} har inga gränssnitt. Välj vilka som ska delta."
            ));
        }
        let have = interfaces(t, n);
        for i in &o.ifaces {
            let ifname = i.iface.trim();
            let area = area_of(&i.area);
            if area.is_none() {
                warn(format!(
                    "Arean \"{}\" på {ifname} i {name} går inte att tolka, så gränssnittet utelämnas.",
                    i.area.trim()
                ));
            }
            let Some((_, addrs)) = have.iter().find(|(x, _)| x == ifname) else {
                warn(format!(
                    "OSPF i {name} pekar på gränssnittet \"{ifname}\", som inte finns."
                ));
                continue;
            };
            let Some(area) = area else { continue };
            for a in addrs {
                if let Some((ip, p)) = a.trim().split_once('/')
                    && let (Ok(ip), Ok(p)) = (ip.parse::<Ipv4Addr>(), p.parse::<u8>())
                    && p <= 32
                {
                    let mask = u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0);
                    let net = (u32::from(ip) & mask, p);
                    if i.passive {
                        passive.push((n.id, net, ifname.to_string()));
                    } else {
                        nets.entry(net).or_default().push((n.id, area, o.hello));
                    }
                }
            }
        }
    }
    for ((net, p), ends) in &nets {
        let net = format!("{}/{p}", Ipv4Addr::from(*net));
        let first = &ends[0];
        let node_name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str()).to_string();
        for e in ends.iter().skip(1) {
            if e.1 != first.1 {
                out.push((
                    e.0,
                    format!(
                        "{} och {} har olika area ({} och {}) på nätet {net}, så de blir inte grannar.",
                        node_name(first.0),
                        node_name(e.0),
                        first.1,
                        e.1
                    ),
                ));
            }
            if e.2 != first.2 {
                out.push((
                    e.0,
                    format!(
                        "{} och {} har olika hello-tid på nätet {net}, så de blir inte grannar.",
                        node_name(first.0),
                        node_name(e.0)
                    ),
                ));
            }
        }
    }
    let node_name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str()).to_string();
    for (node, net, ifname) in passive {
        if let Some(other) = nets.get(&net).and_then(|e| e.iter().find(|e| e.0 != node)) {
            out.push((
                node,
                format!(
                    "{ifname} i {} är passivt, så den blir inte granne med {} där.",
                    node_name(node),
                    node_name(other.0)
                ),
            ));
        }
    }
    out.extend(bgp_problems(t));
    out.extend(rip_problems(t));
    out
}

/// Noden som har adressen, med gränssnittets namn.
pub fn owner_of(t: &Topology, ip: Ipv4Addr) -> Option<(&Node, String)> {
    t.nodes.iter().filter(|n| n.creates_netns()).find_map(|n| {
        interfaces(t, n)
            .into_iter()
            .find(|(_, addrs)| {
                addrs
                    .iter()
                    .any(|a| a.trim().split('/').next().and_then(|x| x.parse().ok()) == Some(ip))
            })
            .map(|(name, _)| (n, name))
    })
}

fn bgp_problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    let mut ids: Vec<(Ipv4Addr, &str)> = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let Some(b) = &n.ns.routing.bgp else { continue };
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        if b.asn == 0 {
            warn(format!("BGP i {name} saknar AS-nummer."));
        }
        let id = b.router_id.trim();
        if !id.is_empty() && id.parse::<Ipv4Addr>().is_err() {
            warn(format!(
                "Router-id \"{id}\" i {name} är ingen IPv4-adress, så FRR väljer ett själv."
            ));
        }
        if let Some(id) = bgp_router_id(t, n) {
            if let Some((_, other)) = ids.iter().find(|(x, _)| *x == id) {
                warn(format!(
                    "{name} och {other} har samma BGP router-id ({id}). Ge dem olika."
                ));
            }
            ids.push((id, name));
        }
        if b.neighbors.is_empty() {
            warn(format!("BGP i {name} har inga grannar."));
        }
        for net in &b.networks {
            if prefix_of(net).is_none() {
                warn(format!(
                    "Nätet \"{}\" i {name} går inte att tolka (t.ex. 10.1.0.0/24), så det annonseras inte.",
                    net.trim()
                ));
            }
        }
        for x in &b.neighbors {
            let text = x.address.trim();
            let Ok(ip) = text.parse::<Ipv4Addr>() else {
                warn(format!("BGP-grannen \"{text}\" i {name} är ingen IPv4-adress."));
                continue;
            };
            let Some((peer, _)) = owner_of(t, ip) else {
                warn(format!(
                    "Ingen enhet i ritningen har BGP-grannen {ip} som {name} pekar på."
                ));
                continue;
            };
            let Some(pb) = &peer.ns.routing.bgp else {
                warn(format!(
                    "{name} har {} ({ip}) som BGP-granne, men den kör inte BGP.",
                    peer.name
                ));
                continue;
            };
            if pb.asn != x.remote_as {
                warn(format!(
                    "{name} väntar sig AS {} av {} ({ip}), men den har AS {}. Sessionen kommer inte upp.",
                    x.remote_as, peer.name, pb.asn
                ));
            }
            let mine = interfaces(t, n);
            let back = pb.neighbors.iter().any(|y| {
                mine.iter()
                    .flat_map(|(_, a)| a)
                    .any(|a| a.trim().split('/').next() == Some(y.address.trim()))
            });
            if !back {
                warn(format!(
                    "{} har inte {name} som BGP-granne, så sessionen kommer inte upp.",
                    peer.name
                ));
            }
        }
    }
    out
}

fn rip_problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let Some(r) = &n.ns.routing.rip else { continue };
        let name = &n.name;
        if r.ifaces.is_empty() {
            out.push((
                n.id,
                format!("RIP i {name} har inga gränssnitt. Välj vilka som ska delta."),
            ));
        }
        let have = interfaces(t, n);
        for i in &r.ifaces {
            let ifname = i.iface.trim();
            if !have.iter().any(|(x, _)| x == ifname) {
                out.push((
                    n.id,
                    format!("RIP i {name} pekar på gränssnittet \"{ifname}\", som inte finns."),
                ));
            }
        }
    }
    out
}

/// Finns zebra och demonerna i `daemons` på datorn?
pub fn installed(daemons: &[&str]) -> bool {
    PROGRAM_DIRS.iter().any(|d| {
        ["zebra"]
            .iter()
            .chain(daemons)
            .all(|p| std::path::Path::new(d).join(p).is_file())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    fn lab() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let r1 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let r2 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let l = t.add_link(r1, r2);
        let l = t.link_mut(l).unwrap();
        l.a.iface.name = "eth0".into();
        l.a.iface.addrs = vec!["10.0.12.1/30".into()];
        l.b.iface.name = "eth0".into();
        l.b.iface.addrs = vec!["10.0.12.2/30".into()];
        let n = t.node_mut(r1).unwrap();
        n.name = "r1".into();
        n.ns.routing.ospf = Some(Ospf {
            ifaces: vec![OspfIface {
                iface: "eth0".into(),
                area: "1".into(),
                cost: 5,
                passive: true,
            }],
            default_originate: true,
            hello: 2,
            ..Ospf::default()
        });
        (t, r1)
    }

    #[test]
    fn konfigurationen_har_falten() {
        let (t, r1) = lab();
        let n = t.node(r1).unwrap();
        assert_eq!(
            ospfd_conf(&t, n, n.ns.routing.ospf.as_ref().unwrap()),
            "! Nätlabb: OSPF på r1.\nhostname r1\ninterface eth0\n ip ospf area 0.0.0.1\n \
             ip ospf cost 5\n ip ospf hello-interval 2\n ip ospf dead-interval 8\n \
             ip ospf passive\nexit\nrouter ospf\n ospf router-id 10.0.12.1\n \
             default-information originate\nexit\n"
        );
    }

    #[test]
    fn fri_text_blir_aldrig_konfigurationsrader() {
        let (mut t, r1) = lab();
        let n = t.node_mut(r1).unwrap();
        let o = n.ns.routing.ospf.as_mut().unwrap();
        o.router_id = "1.1.1.1\nline vty".into();
        o.ifaces = vec![
            OspfIface {
                iface: "eth0\n ip forwarding".into(),
                ..OspfIface::default()
            },
            OspfIface {
                iface: "eth0".into(),
                area: "0\nrouter bgp 1".into(),
                ..OspfIface::default()
            },
        ];
        let n = t.node(r1).unwrap();
        let c = ospfd_conf(&t, n, n.ns.routing.ospf.as_ref().unwrap());
        assert!(
            !c.contains("interface") && !c.contains("vty") && !c.contains("bgp"),
            "{c}"
        );
    }

    #[test]
    fn varningar_for_router_id_area_hello_och_saknade_granssnitt() {
        let (mut t, r1) = lab();
        let r2 = t.nodes[1].id;
        let n = t.node_mut(r1).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf.as_mut().unwrap().ifaces[0].passive = false;
        let n = t.node_mut(r2).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(Ospf {
            router_id: "10.0.12.1".into(),
            ifaces: ["eth0", "eth9"]
                .map(|i| OspfIface {
                    iface: i.into(),
                    ..OspfIface::default()
                })
                .to_vec(),
            ..Ospf::default()
        });
        let all: String = problems(&t).into_iter().map(|p| p.1 + "\n").collect();
        for text in [
            "samma router-id (10.0.12.1)",
            "olika area (0.0.0.1 och 0.0.0.0) på nätet 10.0.12.0/30",
            "olika hello-tid",
            "gränssnittet \"eth9\", som inte finns",
        ] {
            assert!(all.contains(text), "{text}: {all}");
        }
    }

    #[test]
    fn utan_ospf_finns_inga_varningar() {
        let (mut t, r1) = lab();
        t.node_mut(r1).unwrap().ns.routing.ospf = None;
        assert!(problems(&t).is_empty());
    }

    #[test]
    fn grannarna_tolkas_for_frr_8_och_10() {
        let out = r#"% varning
        {"neighbors":{"2.2.2.2":[{"state":"Full\/Backup","address":"10.0.0.2","ifaceName":"e0:10.0.0.1"}],
        "3.3.3.3":[{"nbrState":"Init\/DROther","ifaceAddress":"10.0.1.3","ifaceName":"e1:10.0.1.1"}]}}"#;
        let n = parse_neighbors(out);
        assert_eq!(
            (n[0].router_id.as_str(), n[0].state.as_str(), n[0].iface.as_str()),
            ("2.2.2.2", "Full/Backup", "e0")
        );
        assert_eq!(
            (n[1].address.as_str(), n[1].state.as_str()),
            ("10.0.1.3", "Init/DROther")
        );
        assert!(parse_neighbors("fel").is_empty());
    }

    #[test]
    fn bgp_och_rip_konfigurationen() {
        let (mut t, r1) = lab();
        let n = t.node_mut(r1).unwrap();
        n.ns.routing = Routing {
            bgp: Some(Bgp {
                asn: 65001,
                neighbors: vec![
                    BgpNeighbor {
                        address: "10.0.12.2".into(),
                        remote_as: 65002,
                        next_hop_self: true,
                    },
                    BgpNeighbor {
                        address: "x\n redistribute kernel".into(),
                        remote_as: 1,
                        next_hop_self: false,
                    },
                ],
                networks: vec!["10.1.0.5/24".into(), "0.0.0.0/0\nline vty".into()],
                redistribute_connected: true,
                redistribute_ospf: true,
                ..Bgp::default()
            }),
            rip: Some(Rip {
                ifaces: vec![
                    RipIface {
                        iface: "eth0".into(),
                        passive: true,
                    },
                    RipIface {
                        iface: "e\nrouter".into(),
                        passive: false,
                    },
                ],
                update: 5,
            }),
            ..Routing::default()
        };
        let n = t.node(r1).unwrap();
        let c = configs(&t, n);
        assert_eq!(
            c.iter().map(|x| x.0).collect::<Vec<_>>(),
            ["zebra", "bgpd", "ripd"]
        );
        assert_eq!(
            c[1].1,
            "! Nätlabb: BGP på r1.\nhostname r1\nrouter bgp 65001\n bgp router-id 10.0.12.1\n \
             no bgp ebgp-requires-policy\n no bgp network import-check\n \
             neighbor 10.0.12.2 remote-as 65002\n neighbor 10.0.12.2 timers connect 5\n \
             address-family ipv4 unicast\n  network 10.1.0.0/24\n  redistribute connected\n  \
             redistribute ospf\n  neighbor 10.0.12.2 next-hop-self\n exit-address-family\nexit\n"
        );
        assert_eq!(
            c[2].1,
            "! Nätlabb: RIP på r1.\nhostname r1\nrouter rip\n version 2\n network eth0\n \
             passive-interface eth0\n timers basic 5 30 20\nexit\n"
        );
        let s = serde_json::to_string(&t).unwrap();
        assert_eq!(serde_json::from_str::<Topology>(&s).unwrap(), t);
    }

    #[test]
    fn varningar_for_bgp_och_rip() {
        let (mut t, r1) = lab();
        let r2 = t.nodes[1].id;
        let neighbor = |address: &str, remote_as| BgpNeighbor {
            address: address.into(),
            remote_as,
            next_hop_self: false,
        };
        let n = t.node_mut(r1).unwrap();
        n.ns.forwarding = true;
        n.ns.routing = Routing {
            bgp: Some(Bgp {
                asn: 65001,
                neighbors: vec![neighbor("10.0.12.2", 65009), neighbor("10.9.9.9", 1)],
                networks: vec!["fel".into()],
                ..Bgp::default()
            }),
            rip: Some(Rip {
                ifaces: vec![RipIface {
                    iface: "eth7".into(),
                    passive: false,
                }],
                update: 0,
            }),
            ..Routing::default()
        };
        let n = t.node_mut(r2).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.bgp = Some(Bgp {
            asn: 65002,
            ..Bgp::default()
        });
        let all: String = problems(&t).into_iter().map(|p| p.1 + "\n").collect();
        for text in [
            "väntar sig AS 65009",
            "har inte r1 som BGP-granne",
            "Ingen enhet i ritningen har BGP-grannen 10.9.9.9",
            "Nätet \"fel\"",
            "har inga grannar",
            "gränssnittet \"eth7\"",
        ] {
            assert!(all.contains(text), "{text}: {all}");
        }
    }

    #[test]
    fn bgp_sessioner_och_rip_grannar_tolkas() {
        let p = parse_bgp_summary(
            r#"{"ipv4Unicast":{"as":65001,"peers":{"10.0.0.2":{"remoteAs":65002,"state":"Established","peerUptime":"00:00:05","pfxRcd":2}}}}"#,
        );
        assert_eq!(
            (
                p[0].address.as_str(),
                p[0].remote_as,
                p[0].state.as_str(),
                p[0].prefixes
            ),
            ("10.0.0.2", 65002, "Established", 2)
        );
        assert!(parse_bgp_summary("% BGP instance not found").is_empty());
        let r = parse_rip_status(
            "Routing Protocol is \"rip\"\n  Routing for Networks:\n    eth1\n  Routing Information Sources:\n    \
             Gateway          BadPackets BadRoutes  Distance Last Update\n    10.0.12.2                 0         0       120   00:00:01\n  \
             Distance: (default is 120)\n",
        );
        assert_eq!(
            (r.len(), r[0].address.as_str(), r[0].last_update.as_str()),
            (1, "10.0.12.2", "00:00:01")
        );
    }

    #[test]
    fn area_tolkas() {
        assert_eq!(area_of(""), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(area_of("51"), Some(Ipv4Addr::new(0, 0, 0, 51)));
        assert_eq!(area_of("0.0.0.2"), Some(Ipv4Addr::new(0, 0, 0, 2)));
        assert_eq!(area_of("x"), None);
        assert_eq!(area_of("4294967296"), None);
    }

    #[test]
    fn utan_routing_blir_det_inga_kommandon_och_inga_falt() {
        let mut t = Topology::default();
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let n = t.node(r).unwrap();
        assert!(setup_argv(&t, n).is_empty() && start_argv(&t, n).is_empty());
        assert!(!serde_json::to_string(&t).unwrap().contains("routing"));
    }

    #[test]
    fn falten_sparas_och_laddas() {
        let (t, _) = lab();
        let s = serde_json::to_string(&t).unwrap();
        let back: Topology = serde_json::from_str(&s).unwrap();
        assert_eq!(back, t);
    }
}
