//! Dynamisk routing med FRR: OSPF på routrar (och andra noder med egen
//! namnrymd).
//!
//! Nätlabb startar `zebra` och `ospfd` direkt i nodens namnrymd, inte via
//! `frrinit.sh`. Varje nod får en egen katalog, så att flera routrar och
//! värdens egen FRR inte krockar:
//!
//! ```text
//! /run/natlabb/frr/<nod>/
//!     zebra.conf, ospfd.conf   konfigurationen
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
//! Rutterna från OSPF får `proto ospf` och metrik 20 i kärnan. Planens egna
//! statiska rutter (`proto static`, metrik 0) ligger därför kvar och går före.
//! Planen tar aldrig bort rutter med `flush` eller `del`, och `zebra` tar bort
//! sina egna rutter när den stoppas.
//!
//! [`Routing`] har en del per protokoll. BGP och RIP läggs till som egna fält
//! där, med en konfigurationsfil och en demon till i [`DAEMONS`].

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, Topology};
use crate::services::base64;

/// Mappen för nodernas FRR-kataloger.
pub const RUN_DIR: &str = "/run/natlabb/frr";
/// Demonerna Nätlabb får starta. `zebra` måste stå först.
pub const DAEMONS: [&str; 2] = ["zebra", "ospfd"];
/// `$0` i skriptet som skriver konfigurationen, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-frr";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-frr-start";
/// `$0` i stoppskriptet.
pub const STOP_NAME: &str = "natlabb-frr-stop";
/// `$0` i skriptet som läser grannarna.
pub const SHOW_NAME: &str = "natlabb-frr-show";
/// Katalogerna där distributionerna lägger FRR:s demoner.
pub const PROGRAM_DIRS: [&str; 2] = ["/usr/lib/frr", "/usr/libexec/frr"];

/// Dynamisk routing i en nod, ett fält per protokoll.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Routing {
    /// OSPF version 2. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<Ospf>,
}

impl Routing {
    /// Är inget protokoll påslaget?
    pub fn is_empty(&self) -> bool {
        self.ospf.is_none()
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

/// Router-id som skrivs i konfigurationen: det angivna, annars nodens högsta
/// adress. `None` om noden varken har ett giltigt id eller någon adress.
pub fn router_id(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    let id = n.ns.routing.ospf.as_ref()?.router_id.trim();
    if id.is_empty() {
        highest_addr(t, n)
    } else {
        id.parse().ok()
    }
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
    let Some(start) = out.find('{') else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&out[start..]) else {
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

/// Protokollen i demonlistan, för förhandsgranskningen.
fn protocols(daemons: &[&str]) -> String {
    daemons
        .iter()
        .filter_map(|d| match *d {
            "ospfd" => Some("OSPF"),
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
    // Aktiva OSPF-gränssnitt per nät.
    let mut nets: BTreeMap<(u32, u8), Vec<End>> = BTreeMap::new();
    for n in &t.nodes {
        let Some(o) = &n.ns.routing.ospf else { continue };
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        if !n.creates_netns() {
            warn(format!(
                "OSPF kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        if !installed() {
            warn(format!(
                "FRR är inte installerat, så OSPF i {name} startas inte. Installera paketet frr."
            ));
        }
        if !n.ns.forwarding {
            warn(format!(
                "{name} kör OSPF men vidarebefordrar inte trafik. Slå på vidarebefordran."
            ));
        }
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
            if i.passive {
                continue;
            }
            for a in addrs {
                if let Some((ip, p)) = a.trim().split_once('/')
                    && let (Ok(ip), Ok(p)) = (ip.parse::<Ipv4Addr>(), p.parse::<u8>())
                    && p <= 32
                {
                    let mask = u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0);
                    let net = (u32::from(ip) & mask, p);
                    nets.entry(net).or_default().push((n.id, area, o.hello));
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
    out
}

/// Finns demonerna på datorn?
pub fn installed() -> bool {
    PROGRAM_DIRS
        .iter()
        .any(|d| DAEMONS.iter().all(|p| std::path::Path::new(d).join(p).is_file()))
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
