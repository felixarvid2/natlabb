//! Feltest med ett klick: inför ett fel i det byggda nätet, mät avbrottet med ping åt båda hållen
//! och återställ alltid.
//!
//! - Felen ([`Fault`]) är kablar, switchar, routrar, tjänster och routingdemoner i labbet.
//! - Felet införs och återställs av en **vakt**: ett fast skript som root, i en egen session
//!   (`setsid`), som får felets kommandon och återställningens som argument. Vakten återställer när
//!   feltiden gått ut, eller tidigare om den stoppas. Den lever kvar även om programmet eller
//!   hjälpprocessen dödas, så inget blir kvar trasigt.
//! - Mätningen är `ping -D -O` i nodernas namnrymder, från före felet till efter återställningen.
//! - [`analyze`] räknar avbrott per riktning, [`verdict`] skriver förklaringen och
//!   [`Saved`] sparar körningar bredvid labbfilen så att de kan jämföras.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::backend::{Ownership, collect_owners};
use crate::bond::{self, BondMode};
use crate::exec::Output;
use crate::model::{Node, NodeId, NodeKind, Topology};
use crate::plan::{Cmd, PlanOptions, build_plan};
use crate::{frr, services, vrrp};

/// Vaktens katalog. Det får bara finnas ett feltest åt gången på datorn.
pub const RUN_DIR: &str = "/run/natlabb/faulttest";
/// `$0` i skripten, så att `allow` känner igen dem.
pub const GUARD_NAME: &str = "natlabb-faulttest";
pub const STATUS_NAME: &str = "natlabb-faulttest-status";
pub const STOP_NAME: &str = "natlabb-faulttest-stop";

/// Sekunder mellan proberna.
pub const INTERVAL: f64 = 0.05;
/// Längsta tid felet får vara kvar.
pub const MAX_SECS: u32 = 600;
/// Feltiden om ingen anges.
pub const DEFAULT_SECS: u32 = 10;
/// Probernas tid före felet (utöver starten).
const LEAD: u64 = 3;
/// Probernas tid efter återställningen.
const TAIL: u64 = 10;
/// Längre när en routingdemon startas om: grannskap och rutter ska byggas upp igen.
const TAIL_DAEMON: u64 = 30;

/// Kör ett kommando som root och väntar på det, med en tidsgräns.
pub type Exec = Arc<dyn Fn(&[String], Duration) -> Output + Send + Sync>;

/// En körare i den här processen (som måste vara root), efter kontroll mot tillåtelselistan.
pub fn local_exec() -> Exec {
    Arc::new(|argv: &[String], _| {
        let fail = |e: String| Output {
            code: None,
            stdout: String::new(),
            stderr: e,
        };
        if let Err(why) = crate::allow::check(argv) {
            return fail(format!("Nekad av säkerhetsregel: {why}"));
        }
        let Some((prog, args)) = argv.split_first() else {
            return fail("tomt kommando".into());
        };
        match std::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
        {
            Ok(o) => Output {
                code: o.status.code(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            },
            Err(e) => fail(format!("{prog}: {e}")),
        }
    })
}

// ---------------------------------------------------------------- felen

/// Ett fel i ritningen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Kabeln dras ur.
    Cable(u32),
    /// Switchen stängs av (portarna och bryggan).
    Switch(NodeId),
    /// Routern stängs av (alla gränssnitt).
    Router(NodeId),
    /// En tjänst i noden stoppas: index i `ns.services`.
    Service(NodeId, usize),
    /// Nodens keepalived stoppas.
    Vrrp(NodeId),
    /// En routingdemon (FRR) i noden stoppas.
    Daemon(NodeId, String),
}

fn name_of(t: &Topology, id: NodeId) -> String {
    t.node(id).map(|n| n.name.clone()).unwrap_or_else(|| "?".into())
}

/// Kabelns två gränssnittsnamn (a, b), som de heter i nätet.
fn end_names(t: &Topology, link: u32) -> Option<(String, String)> {
    let l = t.link(link)?;
    let a = t
        .placement(&l.a, &l.b)
        .map(|p| p.ifname)
        .unwrap_or_else(|| l.b.iface.name.clone());
    let b = t
        .placement(&l.b, &l.a)
        .map(|p| p.ifname)
        .unwrap_or_else(|| l.a.iface.name.clone());
    Some((a, b))
}

fn is_router(n: &Node) -> bool {
    n.creates_netns() && (n.kind == NodeKind::Router || n.ns.forwarding)
}

fn engine_key(s: &crate::model::Service) -> String {
    serde_json::to_value(s.engine)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

/// Routingdemonerna (utom `zebra`) som nodens FRR startar.
fn daemons(t: &Topology, n: &Node) -> Vec<String> {
    if !frr::enabled(n) {
        return Vec::new();
    }
    frr::start_argv(t, n)
        .into_iter()
        .skip(5)
        .filter(|d| d != "zebra")
        .collect()
}

/// Felets skrivsätt i `--fel` (går att läsa med [`parse_fault`]).
pub fn spec(t: &Topology, f: &Fault) -> String {
    match f {
        Fault::Cable(l) => {
            let Some(link) = t.link(*l) else {
                return format!("kabel {l}");
            };
            let (a, b) = end_names(t, *l).unwrap_or_default();
            // Switchens port säger tydligast vilken kabel det är.
            let at_b = t.node(link.b.node).is_some_and(|n| n.kind.is_switch())
                || t.node(link.a.node).is_some_and(|n| n.kind.is_single_iface());
            if at_b {
                format!("kabel {}:{b}", name_of(t, link.b.node))
            } else {
                format!("kabel {}:{a}", name_of(t, link.a.node))
            }
        }
        Fault::Switch(n) => format!("switch {}", name_of(t, *n)),
        Fault::Router(n) => format!("router {}", name_of(t, *n)),
        Fault::Service(n, i) => {
            let key = t
                .node(*n)
                .and_then(|x| x.ns.services.get(*i))
                .map(engine_key)
                .unwrap_or_default();
            format!("tjanst {}:{key}", name_of(t, *n))
        }
        Fault::Vrrp(n) => format!("tjanst {}:vrrp", name_of(t, *n)),
        Fault::Daemon(n, d) => format!("tjanst {}:{d}", name_of(t, *n)),
    }
}

/// Felets namn på svenska.
pub fn label(t: &Topology, f: &Fault) -> String {
    match f {
        Fault::Cable(l) => {
            let Some(link) = t.link(*l) else {
                return format!("kabel {l}");
            };
            let (a, b) = end_names(t, *l).unwrap_or_default();
            format!(
                "Dra ur kabeln {} {a} - {} {b}",
                name_of(t, link.a.node),
                name_of(t, link.b.node)
            )
        }
        Fault::Switch(n) => format!("Stäng av switchen {}", name_of(t, *n)),
        Fault::Router(n) => format!("Stäng av routern {}", name_of(t, *n)),
        Fault::Service(n, i) => {
            let what = t
                .node(*n)
                .and_then(|x| x.ns.services.get(*i))
                .map(|s| format!("{} ({})", s.kind.label(), s.engine.label()))
                .unwrap_or_default();
            format!("Stoppa {what} på {}", name_of(t, *n))
        }
        Fault::Vrrp(n) => format!("Stoppa VRRP (keepalived) på {}", name_of(t, *n)),
        Fault::Daemon(n, d) => format!("Stoppa {d} på {}", name_of(t, *n)),
    }
}

/// Alla fel som går att prova i ritningen.
pub fn choices(t: &Topology) -> Vec<Fault> {
    let mut v: Vec<Fault> = t.links.iter().map(|l| Fault::Cable(l.id)).collect();
    v.extend(
        t.nodes
            .iter()
            .filter(|n| n.kind.is_switch())
            .map(|n| Fault::Switch(n.id)),
    );
    v.extend(
        t.nodes
            .iter()
            .filter(|n| is_router(n))
            .map(|n| Fault::Router(n.id)),
    );
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        v.extend((0..n.ns.services.len()).map(|i| Fault::Service(n.id, i)));
        if vrrp::enabled(n) {
            v.push(Fault::Vrrp(n.id));
        }
        v.extend(daemons(t, n).into_iter().map(|d| Fault::Daemon(n.id, d)));
    }
    v
}

fn node_named<'a>(t: &'a Topology, name: &str) -> Result<&'a Node> {
    t.nodes
        .iter()
        .find(|n| n.name == name)
        .ok_or_else(|| anyhow!("Det finns ingen enhet som heter {name}."))
}

/// Tolkar `--fel`: `kabel sw1:eth1`, `kabel sw1-sw2`, `switch sw1`, `router r1`,
/// `tjanst r1:ospfd` (även `vrrp`, `nginx` ...).
pub fn parse_fault(t: &Topology, s: &str) -> Result<Fault> {
    let s = s.trim();
    let (kind, rest) = s
        .split_once(char::is_whitespace)
        .map(|(a, b)| (a, b.trim()))
        .with_context(|| format!("Felet \"{s}\" ska vara t.ex. \"kabel sw1:eth1\" eller \"switch sw1\"."))?;
    let all = choices(t);
    let found = match kind.to_lowercase().as_str() {
        "kabel" => {
            if let Some((node, iface)) = rest.split_once(':') {
                let n = node_named(t, node)?;
                t.links.iter().find_map(|l| {
                    let (a, b) = end_names(t, l.id)?;
                    ((l.a.node == n.id && a == iface) || (l.b.node == n.id && b == iface))
                        .then_some(Fault::Cable(l.id))
                })
            } else {
                // `a-b`: enheternas namn kan innehålla bindestreck.
                let hits: Vec<u32> = t
                    .links
                    .iter()
                    .filter(|l| {
                        let (a, b) = (name_of(t, l.a.node), name_of(t, l.b.node));
                        rest == format!("{a}-{b}") || rest == format!("{b}-{a}")
                    })
                    .map(|l| l.id)
                    .collect();
                if hits.len() > 1 {
                    bail!("Det finns flera kablar mellan {rest}. Ange porten, t.ex. kabel sw1:eth1.");
                }
                hits.first().map(|l| Fault::Cable(*l))
            }
        }
        "switch" => {
            let n = node_named(t, rest)?;
            all.iter().find(|f| **f == Fault::Switch(n.id)).cloned()
        }
        "router" => {
            let n = node_named(t, rest)?;
            all.iter().find(|f| **f == Fault::Router(n.id)).cloned()
        }
        "tjanst" | "tjänst" | "daemon" => {
            let (node, what) = rest
                .split_once(':')
                .context("Ange tjänsten som enhet:tjänst, t.ex. r1:ospfd.")?;
            let n = node_named(t, node)?;
            let what = what.to_lowercase();
            if matches!(what.as_str(), "vrrp" | "keepalived") {
                vrrp::enabled(n).then_some(Fault::Vrrp(n.id))
            } else if daemons(t, n).contains(&what) {
                Some(Fault::Daemon(n.id, what))
            } else {
                n.ns.services
                    .iter()
                    .position(|s| engine_key(s) == what)
                    .map(|i| Fault::Service(n.id, i))
            }
        }
        other => bail!("Okänt slags fel \"{other}\": använd kabel, switch, router eller tjanst."),
    };
    found.with_context(|| format!("Hittar inget som passar \"{s}\" i ritningen."))
}

// ---------------------------------------------------------------- vad som ska köras

/// Läget i det byggda nätet som felet behöver veta: (namnrymd, `None` = datorn).
#[derive(Clone, Debug, Default)]
pub struct Live {
    /// Gränssnitt som är påslagna.
    pub up: BTreeSet<(Option<String>, String)>,
    /// `ip -j route show` och `ip -j -6 route show` per namnrymd.
    pub routes: BTreeMap<String, (String, String)>,
    /// `ip -j addr show` per namnrymd.
    pub addrs: BTreeMap<String, String>,
}

/// Kommandona som inför felen och återställer dem.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Commands {
    pub fault: Vec<Vec<String>>,
    pub restore: Vec<Vec<String>>,
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn link_cmd(ns: Option<&str>, dev: &str, state: &str) -> Vec<String> {
    let mut a = vec!["ip".to_string()];
    if let Some(ns) = ns {
        a.extend(argv(&["-n", ns]));
    }
    a.extend(argv(&["link", "set", dev, state]));
    a
}

fn in_ns(ns: &str, a: Vec<String>) -> Vec<String> {
    let mut v = argv(&["ip", "netns", "exec", ns]);
    v.extend(a);
    v
}

/// Kabelns ände på `node`: (namnrymd, gränssnitt).
fn end_at(t: &Topology, link: u32, node: NodeId) -> Option<(Option<String>, String)> {
    let l = t.link(link)?;
    let (me, peer) = l.ends_for(node)?;
    let p = t.placement(me, peer)?;
    Some((p.ns, p.ifname))
}

/// Änden som tas ner när en kabel dras ur. Helst switchens port: en ände i en router eller dator
/// förlorar sina rutter när den stängs av.
fn cable_end(t: &Topology, link: u32) -> Option<(Option<String>, String)> {
    let l = t.link(link)?;
    let kind = |id| t.node(id).map(|n| n.kind);
    let ends = [l.a.node, l.b.node];
    let switch = ends.iter().find(|n| kind(**n).is_some_and(NodeKind::is_switch));
    let ns = ends
        .iter()
        .find(|n| t.node(**n).is_some_and(|n| n.netns().is_some()));
    switch
        .into_iter()
        .chain(ns)
        .chain(ends.iter())
        .find_map(|n| end_at(t, link, *n))
}

/// Det som startar noden `n`:s tjänst i planen (hela kommandot, i namnrymden).
fn planned(t: &Topology, opts: &PlanOptions, ns: &str, pid: &str) -> Option<Vec<String>> {
    build_plan(t, opts)
        .cmds()
        .map(|c| &c.argv)
        .find(|a| {
            if a.len() < 5 || a[..3] != ["ip", "netns", "exec"] || a[3] != ns {
                return false;
            }
            let inner: Vec<&str> = a[4..].iter().map(String::as_str).collect();
            services::pid_in_argv(&inner).as_deref() == Some(pid)
        })
        .cloned()
}

/// Felens kommandon. `Err` är en förklaring på svenska.
pub fn commands(t: &Topology, opts: &PlanOptions, faults: &[Fault], live: &Live) -> Result<Commands> {
    let mut c = Commands::default();
    // Gränssnitten som ska ner, i den ordning de tas ner. Bryggor sist, så att de slås på först.
    let mut down: Vec<(Option<String>, String)> = Vec::new();
    let mut bridges: Vec<(Option<String>, String)> = Vec::new();
    let mut stopped: Vec<Vec<String>> = Vec::new();
    for f in faults {
        match f {
            Fault::Cable(l) => {
                let end =
                    cable_end(t, *l).with_context(|| format!("{}: ingen ände att ta ner.", label(t, f)))?;
                down.push(end);
            }
            Fault::Switch(id) => {
                for l in t.links_of(*id) {
                    down.extend(end_at(t, l.id, *id));
                }
                bridges.push((None, name_of(t, *id)));
            }
            Fault::Router(id) => {
                for l in t.links_of(*id) {
                    down.extend(end_at(t, l.id, *id));
                }
            }
            Fault::Service(id, i) => {
                let n = t.node(*id).context("Enheten finns inte.")?;
                let ns = n.netns().context("Tjänsten har ingen namnrymd.")?;
                let pid = services::pid_path(n, *i);
                let start = planned(t, opts, ns, &pid).with_context(|| {
                    format!(
                        "{}: tjänsten har ingen process som kan stoppas och startas igen.",
                        label(t, f)
                    )
                })?;
                c.fault.push(in_ns(ns, argv(&["pkill", "-F", &pid])));
                stopped.push(start);
            }
            Fault::Vrrp(id) => {
                let ns = name_of(t, *id);
                c.fault.push(in_ns(&ns, vrrp::stop_argv(&ns)));
                stopped.push(in_ns(&ns, vrrp::start_argv(&ns)));
            }
            Fault::Daemon(id, d) => {
                let n = t.node(*id).context("Enheten finns inte.")?;
                let ns = name_of(t, *id);
                let pid = format!("{}/{d}.pid", frr::node_dir(&ns));
                let mut start = frr::start_argv(t, n);
                start.truncate(5);
                start[3] = frr::RESTART_NAME.into();
                start.push(d.clone());
                c.fault.push(in_ns(&ns, argv(&["pkill", "-F", &pid])));
                stopped.push(in_ns(&ns, start));
            }
        }
    }
    let mut seen = BTreeSet::new();
    down.retain(|e| live.up.contains(e) && seen.insert(e.clone()));
    bridges.retain(|e| live.up.contains(e) && seen.insert(e.clone()));
    for (ns, dev) in down.iter().chain(&bridges) {
        c.fault.push(link_cmd(ns.as_deref(), dev, "down"));
    }
    for (ns, dev) in bridges.iter().chain(&down) {
        c.restore.push(link_cmd(ns.as_deref(), dev, "up"));
    }
    c.restore.extend(restore_addresses(live, &down));
    c.restore.extend(restore_routes(live, &down));
    c.restore.extend(stopped);
    if c.fault.is_empty() {
        bail!("Felet ändrar inget: gränssnitten är redan avstängda.");
    }
    // Vakten skickas som en förfrågan till hjälpprocessen, som har en gräns.
    if guard_argv(1, &c).len() > 480 {
        bail!("Felet berör för mycket för att kunna återställas i ett steg. Välj färre fel.");
    }
    Ok(c)
}

/// Namnrymderna som får gränssnitt nedtagna.
fn downed(down: &[(Option<String>, String)]) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut m: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (ns, dev) in down {
        if let Some(ns) = ns {
            m.entry(ns).or_default().insert(dev);
        }
    }
    m
}

fn json_list(s: &str) -> Vec<serde_json::Value> {
    serde_json::from_str(s).unwrap_or_default()
}

/// IPv6-adresser försvinner när gränssnittet stängs av, så de läggs tillbaka.
fn restore_addresses(live: &Live, down: &[(Option<String>, String)]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for (ns, devs) in downed(down) {
        for link in json_list(live.addrs.get(ns).map_or("", String::as_str)) {
            let Some(dev) = link["ifname"].as_str().filter(|d| devs.contains(d)) else {
                continue;
            };
            for a in link["addr_info"].as_array().into_iter().flatten() {
                if a["family"] != "inet6" || a["scope"] != "global" || a["dynamic"] == true {
                    continue;
                }
                if let (Some(ip), Some(len)) = (a["local"].as_str(), a["prefixlen"].as_u64()) {
                    out.push(argv(&[
                        "ip",
                        "-n",
                        ns,
                        "addr",
                        "replace",
                        &format!("{ip}/{len}"),
                        "dev",
                        dev,
                        "nodad",
                    ]));
                }
            }
        }
    }
    out
}

/// Statiska rutter (och DHCP-rutter) genom ett gränssnitt försvinner när det stängs av.
fn restore_routes(live: &Live, down: &[(Option<String>, String)]) -> Vec<Vec<String>> {
    // Rutter utan nästa hopp först: de andra behöver dem.
    let (mut direct, mut via) = (Vec::new(), Vec::new());
    for (ns, devs) in downed(down) {
        let Some((v4, v6)) = live.routes.get(ns) else {
            continue;
        };
        for (family, text) in [(None, v4), (Some("-6"), v6)] {
            for r in json_list(text) {
                // Kärnans egna och routingprotokollens rutter kommer tillbaka av sig själva.
                let proto = r["protocol"].as_str().unwrap_or("boot");
                if !matches!(proto, "boot" | "static" | "dhcp" | "3" | "4" | "16") {
                    continue;
                }
                let Some(dst) = r["dst"].as_str() else { continue };
                let hop = |h: &serde_json::Value| {
                    let mut a = Vec::new();
                    if let Some(gw) = h["gateway"].as_str() {
                        a.extend(argv(&["via", gw]));
                    }
                    if let Some(dev) = h["dev"].as_str() {
                        a.extend(argv(&["dev", dev]));
                    }
                    a
                };
                let hops = r["nexthops"].as_array();
                let touched = match hops {
                    Some(h) => h
                        .iter()
                        .any(|h| h["dev"].as_str().is_some_and(|d| devs.contains(d))),
                    None => r["dev"].as_str().is_some_and(|d| devs.contains(d)),
                };
                if !touched {
                    continue;
                }
                let mut a = argv(&["ip", "-n", ns]);
                a.extend(family.map(String::from));
                a.extend(argv(&["route", "replace", dst]));
                if let Some(m) = r["metric"].as_u64() {
                    a.extend(argv(&["metric", &m.to_string()]));
                }
                match hops {
                    Some(h) => {
                        for h in h {
                            a.push("nexthop".into());
                            a.extend(hop(h));
                        }
                    }
                    None => a.extend(hop(&r)),
                }
                if r["flags"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|x| x == "onlink"))
                {
                    a.push("onlink".into());
                }
                if r["gateway"].is_string() || hops.is_some() {
                    via.push(a);
                } else {
                    direct.push(a);
                }
            }
        }
    }
    direct.extend(via);
    direct
}

// ---------------------------------------------------------------- vakten

/// Vaktens skript: `$1` katalogen, `$2` feltiden i sekunder, sedan grupper `f|u ANTAL ARG...`
/// (inför felet respektive återställ). Återvänder när felet är infört; vakten fortsätter i en
/// egen session tills den återställt.
pub fn guard_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: feltestets vakt. Inför felet, väntar och återställer alltid.
d="$1"
secs="$2"
shift 2
mkdir -p "${d%/*}" || exit 1
alive() {
    p=$(cat "$d/guard.pid" 2>/dev/null)
    case "$p" in ""|*[!0-9]*) return 1 ;; esac
    grep -qa natlabb-faulttest-guard "/proc/$p/cmdline" 2>/dev/null
}
if ! mkdir "$d" 2>/dev/null; then
    if alive; then
        echo "Ett feltest pågår redan på datorn." >&2
        exit 3
    fi
    rm -rf "$d"
    mkdir "$d" || exit 1
fi
setsid sh -c '
d=$1
secs=$2
shift 2
stop=0
trap "stop=1" TERM INT HUP
echo $$ > "$d/guard.pid"
first() {
    n=$1
    shift
    t=$#
    k=0
    while [ "$k" -lt "$t" ]; do
        if [ "$k" -lt "$n" ]; then set -- "$@" "$1"; fi
        shift
        k=$((k + 1))
    done
    "$@"
}
each() {
    want=$1
    shift
    while [ "$#" -ge 2 ]; do
        kind=$1
        n=$2
        shift 2
        if [ "$kind" = "$want" ]; then
            first "$n" "$@" </dev/null >"$d/out" 2>&1 || echo "miss-$want $(head -n 1 "$d/out")" >>"$d/events"
        fi
        shift "$n"
    done
}
end=$(($(date +%s%N) + secs * 1000000000))
echo "fel $(date +%s.%N)" >>"$d/events"
each f "$@"
echo "infort $(date +%s.%N)" >>"$d/events"
while [ "$stop" = 0 ] && [ "$(date +%s%N)" -lt "$end" ]; do
    sleep 0.1
done
trap "" TERM INT HUP
echo "upp $(date +%s.%N)" >>"$d/events"
each u "$@"
echo "klar $(date +%s.%N)" >>"$d/events"
' natlabb-faulttest-guard "$d" "$secs" "$@" </dev/null >/dev/null 2>&1 &
i=0
while ! grep -q "^infort " "$d/events" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 1200 ]; then
        echo "Feltestets vakt svarar inte." >&2
        p=$(cat "$d/guard.pid" 2>/dev/null)
        case "$p" in ""|*[!0-9]*) ;; *) kill -TERM "$p" ;; esac
        exit 1
    fi
    sleep 0.05
done
cat "$d/events"
"#
}

/// Skriptet som läser vaktens händelser.
pub fn status_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser feltestets händelser.
cat "$1/events" 2>/dev/null
exit 0
"#
}

/// Skriptet som stoppar vakten (som då återställer), väntar och städar.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: återställer feltestet och städar.
d="$1"
p=$(cat "$d/guard.pid" 2>/dev/null)
alive() {
    case "$p" in ""|*[!0-9]*) return 1 ;; esac
    grep -qa natlabb-faulttest-guard "/proc/$p/cmdline" 2>/dev/null
}
if alive; then
    kill -TERM "$p"
    i=0
    while alive && [ "$i" -lt 1200 ]; do
        i=$((i + 1))
        sleep 0.05
    done
    if alive; then
        echo "Feltestets vakt stannade inte." >&2
        exit 1
    fi
fi
cat "$d/events" 2>/dev/null
rm -rf "$d"
rmdir "${d%/*}" 2>/dev/null
exit 0
"#
}

fn script_argv(script: &str, name: &str) -> Vec<String> {
    argv(&["sh", "-c", script, name, RUN_DIR])
}

pub fn guard_argv(secs: u32, c: &Commands) -> Vec<String> {
    let mut a = script_argv(guard_script(), GUARD_NAME);
    a.push(secs.to_string());
    for (kind, list) in [("f", &c.fault), ("u", &c.restore)] {
        for cmd in list {
            a.push(kind.into());
            a.push(cmd.len().to_string());
            a.extend(cmd.iter().cloned());
        }
    }
    a
}

pub fn status_argv() -> Vec<String> {
    script_argv(status_script(), STATUS_NAME)
}

pub fn stop_argv() -> Vec<String> {
    script_argv(stop_script(), STOP_NAME)
}

/// Är `a` ett kommando vakten får köra för att införa ett fel (`restore` = falskt) eller för att
/// återställa? Bara de former [`commands`] ger. `allow` kontrollerar dessutom kommandot självt.
pub fn guard_cmd_ok(restore: bool, a: &[String]) -> bool {
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let state = if restore { "up" } else { "down" };
    match a.as_slice() {
        ["ip", "link", "set", _, s] | ["ip", "-n", _, "link", "set", _, s] => *s == state,
        ["ip", "-n", _, "route", "replace", ..] | ["ip", "-n", _, "-6", "route", "replace", ..] => restore,
        ["ip", "-n", _, "addr", "replace", _, "dev", _, "nodad"] => restore,
        ["ip", "netns", "exec", _, rest @ ..] => {
            let script =
                |s: &str, name: &str| matches!(rest, ["sh", "-c", x, n, ..] if *x == s && *n == name);
            if restore {
                script(frr::start_script(), frr::RESTART_NAME)
                    || script(vrrp::start_script(), vrrp::START_NAME)
                    || services::pid_in_argv(rest).is_some()
                        && !script(services::stop_script(), services::STOP_NAME)
            } else {
                matches!(rest, ["pkill", "-F", _]) || script(vrrp::stop_script(), vrrp::STOP_NAME)
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------- mätningen

/// Vad ett ping med `-D -O` skrev.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Probe {
    /// seq: (svarstid i sekunder sedan 1970, rundtid i sekunder).
    pub replies: BTreeMap<u64, (f64, f64)>,
    pub duplicates: u64,
    pub max_seq: u64,
    /// Tiden på den sista raden (även "no answer yet" och felmeddelanden).
    pub last: f64,
}

pub fn parse_probe(text: &str) -> Probe {
    let mut p = Probe::default();
    for line in text.lines() {
        let Some((ts, rest)) = line.strip_prefix('[').and_then(|l| l.split_once("] ")) else {
            continue;
        };
        let Ok(ts) = ts.parse::<f64>() else { continue };
        let Some(seq) = rest
            .split_once("icmp_seq=")
            .and_then(|(_, r)| r.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        p.max_seq = p.max_seq.max(seq);
        p.last = p.last.max(ts);
        if rest.contains("bytes from") {
            if rest.contains("DUP!") || p.replies.contains_key(&seq) {
                p.duplicates += 1;
                continue;
            }
            let rtt = rest
                .split_once("time=")
                .and_then(|(_, r)| r.split_whitespace().next())
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            p.replies.insert(seq, (ts, rtt / 1000.0));
        }
    }
    p
}

/// En sammanhängande förlust, i sekunder efter felet.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Gap {
    pub start: f64,
    /// Första paketet som kom fram igen; vid `open` mätningens slut.
    pub end: f64,
    /// Trafiken kom aldrig tillbaka under mätningen.
    pub open: bool,
}

/// Mätningen i en riktning. Tider i sekunder efter felet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Direction {
    pub from: String,
    pub to: String,
    pub address: String,
    pub sent: u64,
    pub lost: u64,
    pub duplicates: u64,
    /// Första och sista paketet.
    pub begin: f64,
    pub end: f64,
    pub gaps: Vec<Gap>,
    /// Tiden till första förlusten efter felet.
    pub first_loss: Option<f64>,
    /// Sammanlagd avbrottstid från felet.
    pub outage: f64,
    /// Kom trafiken tillbaka medan felet var kvar?
    pub returned: bool,
    /// Avbrott när felet togs bort.
    pub second_outage: f64,
}

impl Direction {
    /// Trafiken hade inte kommit tillbaka när mätningen slutade.
    pub fn still_down(&self) -> bool {
        self.gaps.iter().any(|g| g.open)
    }
}

/// Ett uppehåll mellan två svar längre än så räknas som avbrott även utan förlorade nummer: ping
/// ökar inte numret när paketet inte går att skicka.
const STALL: f64 = 0.5;

/// Räknar avbrotten. `fault` och `restore` är tiderna (sekunder sedan 1970) då felet infördes och
/// började återställas. Förluster före första svaret (probens start) räknas inte.
pub fn analyze(p: &Probe, fault: f64, restore: f64) -> Direction {
    let mut d = Direction {
        duplicates: p.duplicates,
        ..Direction::default()
    };
    // (nummer, när det skickades, när svaret kom) för paketen som fick svar.
    let mut ok = p.replies.iter().map(|(&seq, &(ts, rtt))| (seq, ts - rtt, ts));
    let Some(mut last) = ok.next() else {
        d.sent = p.max_seq;
        d.lost = p.max_seq;
        return d;
    };
    d.sent = 1;
    d.begin = last.1 - fault;
    let missing = |seqs: u64, seconds: f64| {
        let by_time = if seconds > STALL {
            (seconds / INTERVAL).round() as u64 - 1
        } else {
            0
        };
        seqs.max(by_time)
    };
    for (seq, at, back) in ok {
        let lost = missing(seq - last.0 - 1, at - last.1);
        if lost > 0 {
            // Trafiken är tillbaka när svaret kommer: ett paket som väntat på ARP skickades
            // medan felet var kvar men kom fram först efteråt.
            d.gaps.push(Gap {
                start: (last.1 + INTERVAL).min(at) - fault,
                end: back - fault,
                open: false,
            });
        }
        d.lost += lost;
        d.sent += lost + 1;
        last = (seq, at, back);
    }
    d.end = last.1 - fault;
    // Utan svar i slutet: kortare än en sekund är paket på väg när proben slutade.
    if p.max_seq > last.0 && p.last - last.1 >= 1.0 {
        let lost = missing(p.max_seq - last.0, p.last - last.1);
        d.end = p.last - fault;
        d.gaps.push(Gap {
            start: last.1 + INTERVAL - fault,
            end: d.end,
            open: true,
        });
        d.lost += lost;
        d.sent += lost;
    }
    let lifted = restore - fault;
    // Fladdrar det medan trafiken kommer igång efter återställningen är det samma avbrott.
    let mut gaps: Vec<Gap> = Vec::new();
    for g in std::mem::take(&mut d.gaps) {
        match gaps.last_mut() {
            Some(prev)
                if prev.end >= lifted - 2.0 * INTERVAL && prev.start < lifted && g.start - prev.end < 1.0 =>
            {
                prev.end = g.end;
                prev.open = g.open;
            }
            _ => gaps.push(g),
        }
    }
    d.gaps = gaps;
    // En förlust som börjar just när felet tas bort hör till återställningen.
    let during: Vec<Gap> = d
        .gaps
        .iter()
        .copied()
        .filter(|g| g.start >= -2.0 * INTERVAL && g.start < lifted - 2.0 * INTERVAL)
        .collect();
    d.first_loss = during.first().map(|g| g.start.max(0.0));
    d.outage = during.iter().map(|g| g.end - g.start).sum();
    d.returned = during.iter().all(|g| !g.open && g.end < lifted);
    d.second_outage = d
        .gaps
        .iter()
        .filter(|g| g.start >= lifted - 2.0 * INTERVAL)
        .map(|g| g.end - g.start)
        .sum();
    d
}

// ---------------------------------------------------------------- förklaringen

/// Finns en väg mellan `a` och `b` utan det felet tar bort? Bara switchar och noder som skickar
/// vidare får ligga mellan.
fn connected(t: &Topology, faults: &[Fault], a: NodeId, b: NodeId) -> bool {
    let dead: BTreeSet<NodeId> = faults
        .iter()
        .filter_map(|f| match f {
            Fault::Switch(n) | Fault::Router(n) => Some(*n),
            _ => None,
        })
        .collect();
    let forwards = |id: NodeId| {
        t.node(id)
            .is_some_and(|n| n.kind.is_switch() || n.kind == NodeKind::External || is_router(n))
    };
    let mut seen = BTreeSet::from([a]);
    let mut queue = VecDeque::from([a]);
    while let Some(n) = queue.pop_front() {
        if n == b {
            return true;
        }
        if n != a && !forwards(n) {
            continue;
        }
        for l in t.links_of(n) {
            let next = l.other(n);
            if !faults.contains(&Fault::Cable(l.id)) && !dead.contains(&next) && seen.insert(next) {
                queue.push_back(next);
            }
        }
    }
    false
}

/// Mekanismerna i ritningen som kan ta över just de här felen.
pub fn mechanisms(t: &Topology, faults: &[Fault]) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    let groups = bond::groups(t);
    // Kablarna och noderna som berörs.
    let mut links = BTreeSet::new();
    let mut nodes = BTreeSet::new();
    for f in faults {
        match f {
            Fault::Cable(l) => {
                links.insert(*l);
            }
            Fault::Switch(n) | Fault::Router(n) => {
                nodes.insert(*n);
                links.extend(t.links_of(*n).map(|l| l.id));
            }
            Fault::Vrrp(n) => {
                nodes.insert(*n);
                out.insert("VRRP".into());
            }
            Fault::Daemon(_, d) => {
                out.insert(protocol(d).into());
            }
            Fault::Service(..) => {}
        }
    }
    for g in &groups {
        if !g.links.iter().any(|l| links.contains(l)) {
            continue;
        }
        if g.second.is_some() {
            out.insert("MLAG".into());
        } else if g.links.iter().any(|l| !links.contains(l)) {
            out.insert(
                match g.mode {
                    BondMode::Lacp => "bondet (LACP)",
                    BondMode::ActiveBackup => "bondet (aktiv/reserv)",
                }
                .into(),
            );
        }
    }
    let ends: BTreeSet<NodeId> = links
        .iter()
        .filter_map(|l| t.link(*l))
        .flat_map(|l| [l.a.node, l.b.node])
        .chain(nodes.iter().copied())
        .collect();
    // Spanning tree: en borttagen kabel mellan switchar som ändå når varandra genom andra switchar.
    let switches_reach = |a: NodeId, b: NodeId, skip: u32| {
        let mut seen = BTreeSet::from([a]);
        let mut queue = VecDeque::from([a]);
        while let Some(n) = queue.pop_front() {
            for l in t.links_of(n).filter(|l| l.id != skip) {
                let next = l.other(n);
                if t.node(next).is_some_and(|x| x.kind.is_switch()) && seen.insert(next) {
                    queue.push_back(next);
                }
            }
        }
        seen.contains(&b)
    };
    for l in links.iter().filter_map(|l| t.link(*l)) {
        let (Some(a), Some(b)) = (t.node(l.a.node), t.node(l.b.node)) else {
            continue;
        };
        let bonded = groups.iter().any(|g| g.links.contains(&l.id));
        if a.kind.is_switch()
            && b.kind.is_switch()
            && !bonded
            && (a.switch.stp || b.switch.stp)
            && switches_reach(a.id, b.id, l.id)
        {
            let rstp = a.switch.rstp || b.switch.rstp;
            out.insert(if rstp { "RSTP" } else { "STP" }.into());
        }
    }
    // VRRP: en router med VRRP berörs, själv eller genom en kabel.
    if ends.iter().any(|n| t.node(*n).is_some_and(vrrp::enabled))
        && t.nodes.iter().filter(|n| vrrp::enabled(n)).count() > 1
    {
        out.insert("VRRP".into());
    }
    // Dynamisk routing: felet ligger i vägen mellan routrar (direkt eller genom en switch).
    if ends.iter().any(|n| t.node(*n).is_some_and(is_router)) {
        for n in t.nodes.iter().filter(|n| frr::enabled(n)) {
            out.extend(daemons(t, n).iter().map(|d| protocol(d).to_string()));
        }
    }
    out.into_iter().collect()
}

fn protocol(daemon: &str) -> &'static str {
    match daemon {
        "ospfd" | "ospf6d" => "OSPF",
        "bgpd" => "BGP",
        "isisd" => "IS-IS",
        _ => "RIP",
    }
}

fn secs(s: f64) -> String {
    format!("{s:.1} s").replace('.', ",")
}

/// Kort förklaring per par (båda riktningarna tillsammans).
pub fn verdict(t: &Topology, faults: &[Fault], run: &Run) -> Vec<String> {
    let mech = mechanisms(t, faults);
    let by = |name: &str| t.nodes.iter().find(|n| n.name == name).map(|n| n.id);
    let mut pairs: Vec<(String, String)> = Vec::new();
    for d in &run.directions {
        let key = if pairs.contains(&(d.to.clone(), d.from.clone())) {
            continue;
        } else {
            (d.from.clone(), d.to.clone())
        };
        if !pairs.contains(&key) {
            pairs.push(key);
        }
    }
    let mut out = Vec::new();
    for (a, b) in pairs {
        let dirs: Vec<&Direction> = run
            .directions
            .iter()
            .filter(|d| (d.from == a && d.to == b) || (d.from == b && d.to == a))
            .collect();
        let outage = dirs.iter().map(|d| d.outage).fold(0.0, f64::max);
        let returned = dirs.iter().all(|d| d.returned);
        let other_path = match (by(&a), by(&b)) {
            (Some(x), Some(y)) => Some(connected(t, faults, x, y)),
            _ => None,
        };
        let mut s = format!("{a} och {b}: ");
        if outage == 0.0 {
            s.push_str("trafiken märkte inte felet.");
            if faults.iter().all(|f| matches!(f, Fault::Service(..))) {
                s.push_str(" Ping mäter bara nätet, inte om tjänsten svarar.");
            }
        } else if returned {
            s.push_str(&format!(
                "avbrott i {}, sedan gick trafiken igen trots felet. ",
                secs(outage)
            ));
            match mech.as_slice() {
                [] => s.push_str("Vad i nätet som tog över går inte att avgöra från ritningen."),
                [one] => s.push_str(&format!("Det var {one} som tog över.")),
                many => s.push_str(&format!(
                    "Det kan ha varit {} som tog över.",
                    many.join(" eller ")
                )),
            }
        } else {
            s.push_str(if dirs.iter().any(|d| d.still_down()) {
                "trafiken kom inte tillbaka medan felet var kvar. "
            } else {
                "trafiken kom inte tillbaka förrän felet togs bort. "
            });
            if other_path == Some(false) {
                s.push_str("Ritningen har ingen annan väg: inget ger redundans här.");
            } else if mech.is_empty() {
                s.push_str(
                    "Inget i ritningen tar över av sig självt (statiska rutter eller inget spanning tree).",
                );
            } else {
                s.push_str(&format!(
                    "{} hann inte ta över på {} eller är inte inställt för det här felet.",
                    mech.join(" eller "),
                    secs(run.restore_at)
                ));
            }
        }
        let second = dirs.iter().map(|d| d.second_outage).fold(0.0, f64::max);
        if second > 0.0 {
            s.push_str(&format!(
                " När felet togs bort blev det ett nytt avbrott på {}.",
                secs(second)
            ));
        }
        if dirs.iter().any(|d| d.still_down()) {
            s.push_str(
                " Trafiken hade inte kommit tillbaka när mätningen slutade: kontrollera nätet \
                 en stund efter testet.",
            );
        }
        out.push(s);
    }
    out
}

// ---------------------------------------------------------------- körningen

/// Vad som ska testas.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    pub faults: Vec<Fault>,
    /// (avsändare, mottagare): enhetsnamn, eller en IP-adress som mottagare. Med två enheter mäts
    /// båda hållen.
    pub pairs: Vec<(String, String)>,
    pub seconds: u32,
}

/// `--mellan pc1,pc2`.
pub fn parse_pair(s: &str) -> Result<(String, String)> {
    let (a, b) = s
        .split_once(',')
        .with_context(|| format!("\"{s}\" ska vara två enheter med komma emellan, t.ex. pc1,pc2."))?;
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() || b.is_empty() || a == b {
        bail!("\"{s}\" ska vara två olika enheter.");
    }
    Ok((a.into(), b.into()))
}

/// Resultatet av ett feltest.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Run {
    /// Felen på svenska.
    pub faults: Vec<String>,
    /// Felen som `--fel`.
    pub specs: Vec<String>,
    pub seconds: u32,
    /// När återställningen började, sekunder efter felet.
    pub restore_at: f64,
    pub directions: Vec<Direction>,
    pub verdict: Vec<String>,
    /// Riktningar som inte mättes.
    #[serde(default)]
    pub notes: Vec<String>,
    /// Kommandon som misslyckades.
    pub warnings: Vec<String>,
}

impl Run {
    /// Resultatet som text (CLI, MCP).
    pub fn text(&self) -> String {
        let mut s = format!("Fel: {} i {} s\n", self.faults.join(" och "), self.seconds);
        for d in &self.directions {
            s.push_str(&format!(
                "{} till {} ({}): {} av {} paket borta, {} dubbletter, ",
                d.from, d.to, d.address, d.lost, d.sent, d.duplicates
            ));
            match d.first_loss {
                None => s.push_str("inget avbrott"),
                Some(f) => s.push_str(&format!(
                    "första förlusten efter {}, avbrott {}{}",
                    secs(f),
                    secs(d.outage),
                    if d.still_down() {
                        " (inte tillbaka när mätningen slutade)"
                    } else if d.returned {
                        ""
                    } else {
                        " (tillbaka först efter återställningen)"
                    }
                )),
            }
            if d.second_outage > 0.0 {
                s.push_str(&format!(
                    ", nytt avbrott vid återställningen {}",
                    secs(d.second_outage)
                ));
            }
            s.push('\n');
        }
        for v in &self.verdict {
            s.push_str(v);
            s.push('\n');
        }
        for n in &self.notes {
            s.push_str(n);
            s.push('\n');
        }
        for w in &self.warnings {
            s.push_str(&format!("Varning: {w}\n"));
        }
        s
    }
}

/// En riktning att mäta.
struct Target {
    from: String,
    ns: String,
    to: String,
    address: String,
}

/// Enhetens adress: den första i ritningen, annars den första i det byggda nätet (DHCP).
fn address_of(t: &Topology, n: &Node, live: &Live) -> Option<String> {
    let drawn = t.links.iter().find_map(|l| {
        let (me, _) = l.ends_for(n.id)?;
        me.iface.addrs.first()
    });
    if let Some(a) = drawn {
        return Some(a.split('/').next().unwrap_or(a).to_string());
    }
    let links = json_list(live.addrs.get(n.netns()?)?);
    let of = |family: &str| {
        links
            .iter()
            .filter(|l| l["ifname"] != "lo")
            .flat_map(|l| l["addr_info"].as_array().cloned().unwrap_or_default())
            .find(|a| a["family"] == family && a["scope"] == "global")
            .and_then(|a| a["local"].as_str().map(String::from))
    };
    of("inet").or_else(|| of("inet6"))
}

fn targets(t: &Topology, req: &Request, live: &Live) -> Result<Vec<Target>> {
    let mut out: Vec<Target> = Vec::new();
    for (a, b) in &req.pairs {
        let a_node = node_named(t, a)?;
        let a_ns = a_node
            .netns()
            .with_context(|| format!("{a} har ingen egen namnrymd och kan inte pinga."))?;
        let mut add = |from: &str, ns: &str, to: &str, address: String| {
            if !out.iter().any(|x| x.from == from && x.to == to) {
                out.push(Target {
                    from: from.into(),
                    ns: ns.into(),
                    to: to.into(),
                    address,
                });
            }
        };
        if b.parse::<std::net::IpAddr>().is_ok() {
            add(a, a_ns, b, b.clone());
            continue;
        }
        let b_node = node_named(t, b)?;
        let addr = |n: &Node| {
            address_of(t, n, live).with_context(|| format!("{} har ingen adress att pinga.", n.name))
        };
        add(a, a_ns, b, addr(b_node)?);
        if let Some(b_ns) = b_node.netns() {
            add(b, b_ns, a, addr(a_node)?);
        }
    }
    if out.len() > 12 {
        bail!("Välj högst sex par.");
    }
    Ok(out)
}

fn check_out(o: Output, what: &str) -> Result<String> {
    if o.ok() {
        Ok(o.stdout)
    } else {
        Err(anyhow!("{what}: {}", o.stderr.trim()))
    }
}

/// Läser av det byggda nätet och kontrollerar att allt testet rör är labbets eget.
fn read_live(t: &Topology, exec: &Exec) -> Result<Live> {
    let nss: Vec<String> = t
        .nodes
        .iter()
        .filter_map(|n| n.netns().map(String::from))
        .collect();
    let run = {
        let exec = exec.clone();
        move |c: &Cmd| -> Result<Output> { Ok(exec(&c.argv, Duration::from_secs(30))) }
    };
    let owners = collect_owners(&run, &nss, Default::default());
    for ns in &nss {
        if owners.namespace(ns) != Ownership::Ours {
            bail!("Nätet är inte byggt: namnrymden {ns} finns inte eller tillhör inte Nätlabb. Bygg först.");
        }
    }
    for n in t.nodes.iter().filter(|n| n.kind.is_switch()) {
        let m = if n.kind == NodeKind::OvsSwitch {
            &owners.ovs_bridges
        } else {
            &owners.host_links
        };
        if m.as_ref().and_then(|m| m.get(&n.name)) != Some(&true) {
            bail!(
                "Nätet är inte byggt: switchen {} finns inte eller tillhör inte Nätlabb. Bygg först.",
                n.name
            );
        }
    }
    let mut live = Live::default();
    let ip = |args: &[&str]| -> Result<String> {
        let mut a = vec!["ip"];
        a.extend_from_slice(args);
        check_out(exec(&argv(&a), Duration::from_secs(30)), "kunde inte läsa nätet")
    };
    let mut links = |ns: Option<&str>, json: String| {
        for l in json_list(&json) {
            let up = l["flags"].as_array().is_some_and(|f| f.iter().any(|x| x == "UP"));
            if let Some(name) = l["ifname"].as_str().filter(|_| up) {
                live.up.insert((ns.map(String::from), name.to_string()));
            }
        }
    };
    links(None, ip(&["-j", "link", "show"])?);
    for ns in &nss {
        links(Some(ns), ip(&["-n", ns, "-j", "link", "show"])?);
    }
    for ns in &nss {
        let v4 = ip(&["-n", ns, "-j", "route", "show"])?;
        let v6 = ip(&["-n", ns, "-6", "-j", "route", "show"]).unwrap_or_default();
        live.routes.insert(ns.clone(), (v4, v6));
        live.addrs
            .insert(ns.clone(), ip(&["-n", ns, "-j", "addr", "show"])?);
    }
    Ok(live)
}

fn ping_argv(ns: &str, address: &str, extra: &[&str]) -> Vec<String> {
    let mut a = argv(&["ip", "netns", "exec", ns, "ping", "-n"]);
    a.extend(argv(extra));
    a.push(address.into());
    a
}

/// Stoppar vakten (som återställer) när värdet släpps, även vid fel.
struct Armed<'a> {
    exec: &'a Exec,
    done: bool,
}

impl Armed<'_> {
    fn stop(&mut self) -> Output {
        self.done = true;
        (self.exec)(&stop_argv(), Duration::from_secs(90))
    }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.stop();
        }
    }
}

/// Tiden för händelsen `name` i vaktens händelser.
fn event(events: &str, name: &str) -> Option<f64> {
    events
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok())
}

fn sleep(d: Duration, cancel: &AtomicBool) -> Result<()> {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if cancel.load(Ordering::SeqCst) {
            bail!("Feltestet avbröts. Felet är återställt.");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Kör ett feltest i det byggda nätet. `progress` får en rad per skede. Felet återställs alltid.
pub fn run(
    t: &Topology,
    opts: &PlanOptions,
    req: &Request,
    exec: Exec,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&str),
) -> Result<Run> {
    if req.faults.is_empty() {
        bail!("Välj minst ett fel.");
    }
    if req.pairs.is_empty() {
        bail!("Välj vilka enheter som ska nå varandra.");
    }
    if req.seconds == 0 || req.seconds > MAX_SECS {
        bail!("Feltiden ska vara 1 till {MAX_SECS} sekunder.");
    }
    progress("Läser av det byggda nätet.");
    let live = read_live(t, &exec)?;
    let cmds = commands(t, opts, &req.faults, &live)?;
    for c in &cmds.fault {
        if let [.., p, f, pid] = c.as_slice()
            && p == "pkill"
            && f == "-F"
        {
            let check = in_ns(&c[3], argv(&["pkill", "-0", "-F", pid]));
            if !exec(&check, Duration::from_secs(10)).ok() {
                bail!("Tjänsten som skulle stoppas körs inte.");
            }
        }
    }
    let guard = guard_argv(req.seconds, &cmds);
    crate::allow::check(&guard).map_err(|e| anyhow!("Nekad av säkerhetsregel: {e}"))?;
    let wanted = targets(t, req, &live)?;

    progress("Kontrollerar att enheterna når varandra före felet.");
    let (mut targets, mut missing) = (Vec::new(), Vec::new());
    for x in wanted {
        let ping = ping_argv(&x.ns, &x.address, &["-c", "1", "-W", "1"]);
        // Når motsatt håll inte fram (NAT, brandvägg) räcker några få försök.
        let tries = if targets.iter().any(|y: &Target| y.from == x.to && y.to == x.from) {
            4
        } else {
            12
        };
        let mut ok = false;
        for _ in 0..tries {
            ok = exec(&ping, Duration::from_secs(10)).ok();
            if ok {
                break;
            }
            sleep(Duration::from_millis(500), cancel)?;
        }
        if ok {
            targets.push(x);
        } else {
            missing.push(x);
        }
    }
    // Ett par kräver att minst ett håll når fram.
    for x in &missing {
        if !targets.iter().any(|y| y.from == x.to && y.to == x.from) {
            bail!(
                "{} når inte {} ({}) redan före felet. Inget har ändrats.",
                x.from,
                x.to,
                x.address
            );
        }
    }

    progress("Mäter före felet.");
    let daemon = req.faults.iter().any(|f| matches!(f, Fault::Daemon(..)));
    let total = LEAD + u64::from(req.seconds) + if daemon { TAIL_DAEMON } else { TAIL };
    // Ett antal paket i stället för `-w`: med `-w` slutar ping vid första ICMP-felet.
    let count = (total as f64 / INTERVAL).round() as u64;
    let probes: Vec<_> = targets
        .iter()
        .map(|x| {
            let argv = ping_argv(
                &x.ns,
                &x.address,
                &["-D", "-O", "-i", "0.05", "-W", "1", "-c", &count.to_string()],
            );
            let exec = exec.clone();
            std::thread::spawn(move || exec(&argv, Duration::from_secs(total * 3 + 60)))
        })
        .collect();
    sleep(Duration::from_secs(LEAD), cancel)?;

    progress("Inför felet.");
    let armed_at = Instant::now();
    let mut armed = Armed {
        exec: &exec,
        done: false,
    };
    let o = exec(&guard, Duration::from_secs(90));
    if !o.ok() {
        // Ett annat tests vakt får inte stoppas.
        armed.done = o.code == Some(3);
        bail!("Felet kunde inte införas: {}", o.stderr.trim());
    }
    progress(&format!(
        "Felet är infört. Det återställs efter {} s.",
        req.seconds
    ));
    let limit = Duration::from_secs(u64::from(req.seconds) + 120);
    loop {
        sleep(Duration::from_millis(500), cancel)?;
        let s = exec(&status_argv(), Duration::from_secs(30));
        if event(&s.stdout, "klar").is_some() {
            break;
        }
        if armed_at.elapsed() > limit {
            bail!("Vakten har inte återställt felet i tid.");
        }
    }
    progress("Felet är återställt. Mäter efter återställningen.");
    let events = check_out(armed.stop(), "återställningen")?;
    let (Some(fault_at), Some(restore_at)) = (event(&events, "fel"), event(&events, "upp")) else {
        bail!("Vaktens händelser gick inte att läsa: {events}");
    };
    while !probes.iter().all(|p| p.is_finished()) {
        sleep(Duration::from_millis(100), cancel)?;
    }

    let mut result = Run {
        faults: req.faults.iter().map(|f| label(t, f)).collect(),
        specs: req.faults.iter().map(|f| spec(t, f)).collect(),
        seconds: req.seconds,
        restore_at: restore_at - fault_at,
        warnings: events
            .lines()
            .filter_map(|l| {
                l.strip_prefix("miss-u ")
                    .map(|m| format!("återställningen misslyckades delvis: {m}"))
                    .or_else(|| {
                        l.strip_prefix("miss-f ")
                            .map(|m| format!("felet infördes bara delvis: {m}"))
                    })
            })
            .collect(),
        notes: missing
            .iter()
            .map(|x| {
                format!(
                    "{} till {} ({}) mättes inte: den når inte fram ens före felet (NAT eller brandvägg).",
                    x.from, x.to, x.address
                )
            })
            .collect(),
        ..Run::default()
    };
    for (x, p) in targets.into_iter().zip(probes) {
        let out = p.join().map_err(|_| anyhow!("mätningen kraschade"))?;
        let probe = parse_probe(&out.stdout);
        if probe.replies.is_empty() {
            bail!("Mätningen från {} fick inga svar: {}", x.from, out.stderr.trim());
        }
        let mut d = analyze(&probe, fault_at, restore_at);
        (d.from, d.to, d.address) = (x.from, x.to, x.address);
        result.directions.push(d);
    }
    result.verdict = verdict(t, &req.faults, &result);
    Ok(result)
}

// ---------------------------------------------------------------- sparade körningar

/// En sparad körning, för att jämföra före och efter.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Saved {
    pub name: String,
    /// Sekunder sedan 1970.
    pub when: u64,
    /// Med i labbrapporten.
    #[serde(default)]
    pub in_report: bool,
    pub run: Run,
}

/// Filen med sparade körningar, bredvid labbfilen.
pub fn saved_path(lab: &Path) -> PathBuf {
    lab.with_extension("feltest.json")
}

/// Sparade körningar. Saknas filen: tom lista.
pub fn load_saved(lab: &Path) -> Result<Vec<Saved>> {
    let path = saved_path(lab);
    match std::fs::read_to_string(&path) {
        Ok(s) => serde_json::from_str(&s).with_context(|| format!("{} går inte att läsa", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("{} går inte att läsa", path.display())),
    }
}

pub fn write_saved(lab: &Path, list: &[Saved]) -> Result<()> {
    let path = saved_path(lab);
    std::fs::write(&path, serde_json::to_string_pretty(list)?)
        .with_context(|| format!("kunde inte skriva {}", path.display()))
}

/// Sparar en körning; samma namn ersätts.
pub fn save(lab: &Path, name: &str, run: &Run, in_report: bool) -> Result<()> {
    let mut list = load_saved(lab)?;
    list.retain(|s| s.name != name);
    list.push(Saved {
        name: name.into(),
        when: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        in_report,
        run: run.clone(),
    });
    write_saved(lab, &list)
}

/// Jämförelsen mellan två körningar, en rad per riktning som finns i båda.
pub fn compare(before: &Run, after: &Run) -> Vec<String> {
    after
        .directions
        .iter()
        .filter_map(|a| {
            let b = before
                .directions
                .iter()
                .find(|b| b.from == a.from && b.to == a.to)?;
            Some(format!(
                "{} till {}: avbrott {} före, {} efter",
                a.from,
                a.to,
                secs(b.outage),
                secs(a.outage)
            ))
        })
        .collect()
}

#[cfg(test)]
#[path = "faulttest_tests.rs"]
mod tests;
