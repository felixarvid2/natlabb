//! Adresser, VLAN och rutter i det byggda nätet. Bara läsande kommandon, och resultatet
//! säger vad som faktiskt lästes av. Går det inte att läsa blir det "gick inte att prova".

use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;

use super::{Part, Runner};
use crate::model::{Node, NodeKind, Topology};

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|s| s.to_string()).collect()
}

/// Kommandot i enhetens namnrymd, eller i datorns egen för en värd utan namnrymd.
fn in_node(n: &Node, words: &[&str]) -> Vec<String> {
    match n.netns() {
        Some(ns) => {
            let mut v = argv(&["ip", "netns", "exec", ns]);
            v.extend(argv(words));
            v
        }
        None => argv(words),
    }
}

/// Utdatan från ett läsande kommando, eller varför det inte gick.
fn read(run: &Runner, cmd: &[String], who: &str) -> Result<String, String> {
    let o = run(cmd, Duration::from_secs(20));
    if o.code == Some(0) {
        return Ok(o.stdout);
    }
    if o.stderr.contains("Cannot open network namespace")
        || o.stderr.contains("setting the network namespace")
    {
        return Err("Enheten är inte byggd.".into());
    }
    Err(format!("Det gick inte att läsa av {who}."))
}

fn json_list(text: &str, who: &str) -> Result<Vec<Value>, String> {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .ok_or_else(|| format!("Det gick inte att läsa av {who}."))
}

fn node<'a>(t: &'a Topology, name: &str) -> Result<&'a Node, Part> {
    t.nodes
        .iter()
        .find(|n| n.name == name)
        .ok_or_else(|| Part::unknown(format!("Enheten {name} finns inte i det byggda nätet.")))
}

/// En enhet med egna adresser och rutter.
fn l3<'a>(t: &'a Topology, name: &str) -> Result<&'a Node, Part> {
    let n = node(t, name)?;
    if n.is_l3() {
        Ok(n)
    } else {
        Err(Part::unknown(format!(
            "{name} har inga egna adresser eller rutter att läsa av."
        )))
    }
}

/// `10.0.0.0/24`, `2001:db8::/64` eller en enda adress, som (nätadress, prefix).
pub(super) fn prefix(s: &str) -> Option<(IpAddr, u8)> {
    let (a, len) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip: IpAddr = a.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    (len <= max).then(|| (masked(ip, len), len))
}

fn masked(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

// ---------------------------------------------------------------- adresser

/// Har gränssnittet (`*` = vilket som helst) en adress i nätet just nu?
pub(super) fn address(t: &Topology, enhet: &str, iface: &str, nat: &str, run: &Runner) -> Part {
    let (n, net) = match (l3(t, enhet), prefix(nat)) {
        (Err(p), _) => return p,
        (_, None) => return Part::unknown(format!("Ogiltigt nät i testet: {nat}")),
        (Ok(n), Some(net)) => (n, net),
    };
    let links = match read(run, &in_node(n, &["ip", "-j", "addr", "show"]), enhet)
        .and_then(|s| json_list(&s, enhet))
    {
        Ok(l) => l,
        Err(e) => return Part::unknown(e),
    };
    let wanted: Vec<&Value> = links
        .iter()
        .filter(|l| {
            let name = l["ifname"].as_str().unwrap_or("");
            name != "lo" && (iface == "*" || name == iface)
        })
        .collect();
    let port = if iface == "*" {
        enhet.to_string()
    } else {
        format!("{enhet}:{iface}")
    };
    if wanted.is_empty() {
        return Part::fail(format!("Gränssnittet {port} finns inte i det byggda nätet."));
    }
    let mut seen = Vec::new();
    for l in wanted {
        let dev = l["ifname"].as_str().unwrap_or("");
        for a in l["addr_info"].as_array().into_iter().flatten() {
            let (Some(local), Some(len)) = (a["local"].as_str(), a["prefixlen"].as_u64()) else {
                continue;
            };
            let Ok(ip) = local.parse::<IpAddr>() else {
                continue;
            };
            if a["scope"].as_str() == Some("link") {
                continue;
            }
            if ip.is_ipv4() == net.0.is_ipv4() && masked(ip, net.1) == net.0 {
                return Part::note(format!("Avläst i {enhet}: {dev} har {local}/{len}."));
            }
            seen.push(format!("{local}/{len}"));
        }
    }
    if seen.is_empty() {
        Part::fail(format!("{port} har ingen adress i det byggda nätet."))
    } else {
        let list = seen.join(", ");
        Part::fail(format!(
            "{port} har {list} i det byggda nätet, inte en adress i {nat}."
        ))
    }
}

// ---------------------------------------------------------------- VLAN

/// Vad porten ska vara.
#[derive(Clone, Copy)]
pub(super) enum Want<'a> {
    Access(u16),
    Trunk(&'a [u16]),
}

/// Portens VLAN så som switchen har dem.
#[derive(Default, Debug)]
struct Port {
    /// Det VLAN otaggade ramar hör till, in och ut.
    untagged: Option<u16>,
    tagged: Vec<u16>,
    /// Open vSwitch utan lista: trunken bär alla VLAN.
    all: bool,
}

impl Port {
    fn describe(&self) -> String {
        if self.all {
            return "trunk för alla VLAN".into();
        }
        let tagged: Vec<String> = self.tagged.iter().map(u16::to_string).collect();
        let tagged = tagged.join(", ");
        match (self.untagged, tagged.is_empty()) {
            (Some(u), true) => format!("VLAN {u} otaggat"),
            (Some(u), false) => format!("VLAN {u} otaggat och {tagged} taggat"),
            (None, false) => format!("VLAN {tagged} taggat"),
            (None, true) => "inget VLAN".into(),
        }
    }
}

/// `bridge -j vlan show dev PORT`.
fn bridge_port(json: &str, dev: &str) -> Option<Port> {
    let v: Value = serde_json::from_str(json).ok()?;
    let mut port = Port::default();
    let (mut pvid, mut egress) = (None, None);
    for p in v.as_array()? {
        if p["ifname"].as_str() != Some(dev) {
            continue;
        }
        for e in p["vlans"].as_array().into_iter().flatten() {
            let from = u16::try_from(e["vlan"].as_u64()?).ok()?;
            let to = e["vlanEnd"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(from);
            let flag = |f: &str| e["flags"].as_array().is_some_and(|l| l.iter().any(|x| x == f));
            if flag("PVID") {
                pvid = Some(from);
            }
            if flag("Egress Untagged") {
                egress = Some(from);
            } else {
                port.tagged.extend(from..=to.max(from));
            }
        }
    }
    port.untagged = pvid.filter(|p| egress == Some(*p));
    Some(port)
}

/// `ovs-vsctl --format=json -- --columns=name,tag,trunks,vlan_mode list Port`.
fn ovs_port(json: &str, dev: &str) -> Option<Port> {
    let v: Value = serde_json::from_str(json).ok()?;
    // Ett värde är ett tal, eller `["set",[..]]`.
    let numbers = |x: &Value| -> Vec<u16> {
        let one = |n: &Value| n.as_u64().and_then(|n| u16::try_from(n).ok());
        match one(x) {
            Some(n) => vec![n],
            None => x[1].as_array().into_iter().flatten().filter_map(one).collect(),
        }
    };
    let row = v["data"]
        .as_array()?
        .iter()
        .find(|r| r[0].as_str() == Some(dev))?;
    let tag = numbers(&row[1]).first().copied();
    let trunks = numbers(&row[2]);
    let mode = row[3].as_str().unwrap_or("");
    let native = mode.starts_with("native");
    Some(match tag {
        Some(t) if native => Port {
            untagged: Some(t),
            all: trunks.is_empty(),
            tagged: trunks.into_iter().filter(|v| *v != t).collect(),
        },
        // Utan läge är en port med tagg en accessport.
        Some(t) => Port {
            untagged: Some(t),
            tagged: trunks.into_iter().filter(|v| *v != t).collect(),
            all: false,
        },
        None => Port {
            untagged: None,
            all: trunks.is_empty() && mode != "access",
            tagged: trunks,
        },
    })
}

/// Switchporten (nod och enhetsnamn i kärnan) som kravet gäller. Står en dator i kravet
/// gäller switchporten i andra änden av dess kabel.
fn switch_port<'a>(t: &'a Topology, enhet: &str, port: &str) -> Option<(&'a Node, String, Option<u16>)> {
    let me = t.nodes.iter().find(|n| n.name == enhet)?;
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            if ep.node != me.id || ep.iface.name != port {
                continue;
            }
            let (sw, ep, peer) = if me.kind.is_switch() {
                (me, ep, peer)
            } else {
                (t.node(peer.node).filter(|n| n.kind.is_switch())?, peer, ep)
            };
            let dev = t.placement(ep, peer)?.ifname;
            return Some((sw, dev, ep.iface.voice_vlan));
        }
    }
    None
}

/// VLAN:et på porten så som switchen har det just nu, även det som 802.1X har delat ut.
pub(super) fn vlan(t: &Topology, enhet: &str, port: &str, want: Want, run: &Runner) -> Part {
    if let Err(p) = node(t, enhet) {
        return p;
    }
    let bonded = crate::bond::logical(t);
    let Some((sw, dev, voice)) = switch_port(&bonded, enhet, port) else {
        return Part::unknown(format!(
            "VLAN går bara att läsa av på en switchport, och {enhet}:{port} är ingen sådan."
        ));
    };
    let name = sw.name.as_str();
    let ovs = sw.kind == NodeKind::OvsSwitch;
    let state = if ovs {
        ovs_state(name, &dev, run)
    } else {
        bridge_state(name, &dev, run)
    };
    let (have, filtering) = match state {
        Ok(s) => s,
        Err(p) => return p,
    };
    if !filtering {
        // Utan VLAN-filter hör allt till ett enda nät.
        let ok = matches!(want, Want::Access(1));
        let why =
            format!("Avläst på {name}: bryggan skiljer inte på VLAN, så porten {dev} är inte i något eget.");
        return if ok { Part::note(why) } else { Part::fail(why) };
    }
    let found = have.describe();
    let mut text = format!("Avläst på {name}: porten {dev} har {found}.");
    if crate::nac::applies(t, sw) {
        text.push_str(" Switchen delar ut VLAN vid inloggning (802.1X).");
    }
    let ok = match want {
        Want::Access(v) => {
            !have.all && have.untagged == Some(v) && have.tagged.iter().all(|t| Some(*t) == voice)
        }
        Want::Trunk(vids) => {
            have.all
                || vids
                    .iter()
                    .all(|v| have.tagged.contains(v) || have.untagged == Some(*v))
        }
    };
    if ok { Part::note(text) } else { Part::fail(text) }
}

/// (portens VLAN, om bryggan skiljer på VLAN)
fn bridge_state(br: &str, dev: &str, run: &Runner) -> Result<(Port, bool), Part> {
    let link = |d: &str| -> Result<Value, Part> {
        let cmd = argv(&["ip", "-j", "-d", "link", "show", "dev", d]);
        read(run, &cmd, d)
            .and_then(|s| json_list(&s, d))
            .and_then(|l| {
                l.into_iter()
                    .next()
                    .ok_or_else(|| format!("Det gick inte att läsa av {d}."))
            })
            .map_err(Part::unknown)
    };
    if link(dev)?["master"].as_str() != Some(br) {
        return Err(Part::fail(format!(
            "Porten {dev} sitter inte i {br} i det byggda nätet."
        )));
    }
    let filtering = link(br)?["linkinfo"]["info_data"]["vlan_filtering"].as_u64() == Some(1);
    let cmd = argv(&["bridge", "-j", "vlan", "show", "dev", dev]);
    let out = read(run, &cmd, dev).map_err(Part::unknown)?;
    let port =
        bridge_port(&out, dev).ok_or_else(|| Part::unknown(format!("Det gick inte att läsa av {dev}.")))?;
    Ok((port, filtering))
}

fn ovs_state(br: &str, dev: &str, run: &Runner) -> Result<(Port, bool), Part> {
    let cmd = argv(&["ovs-vsctl", "port-to-br", dev]);
    if read(run, &cmd, dev).map_err(Part::unknown)?.trim() != br {
        return Err(Part::fail(format!(
            "Porten {dev} sitter inte i {br} i det byggda nätet."
        )));
    }
    let cmd = argv(&[
        "ovs-vsctl",
        "--format=json",
        "--",
        "--columns=name,tag,trunks,vlan_mode",
        "list",
        "Port",
    ]);
    let out = read(run, &cmd, br).map_err(Part::unknown)?;
    let port =
        ovs_port(&out, dev).ok_or_else(|| Part::unknown(format!("Det gick inte att läsa av {dev}.")))?;
    Ok((port, true))
}

// ---------------------------------------------------------------- rutter

/// Protokollet som det visas.
fn protocol(p: &str) -> &str {
    match p {
        "ospf" | "188" => "OSPF",
        "bgp" | "186" => "BGP",
        "isis" | "187" => "IS-IS",
        "rip" | "189" => "RIP",
        "eigrp" | "192" => "EIGRP",
        "static" | "boot" | "196" => "statisk",
        "kernel" => "direktansluten",
        "dhcp" => "DHCP",
        "ra" => "IPv6-annons",
        other => other,
    }
}

/// VRF:en som rutten väntas i: den ritade statiska ruttens, annars den för gränssnittet vars
/// nät nästa hopp ligger i. Tom = den vanliga tabellen.
pub(super) fn vrf_of(t: &Topology, n: &Node, mal: &str, via: &str) -> String {
    if let Some(r) =
        n.ns.routes
            .iter()
            .find(|r| r.dest.trim() == mal && r.via.trim() == via)
    {
        return r.vrf.clone();
    }
    let Ok(hop) = via.parse::<IpAddr>() else {
        return String::new();
    };
    let contains = |a: &str| {
        prefix(a).is_some_and(|(net, len)| net.is_ipv4() == hop.is_ipv4() && masked(hop, len) == net)
    };
    for (e, _) in t.links_of(n.id).filter_map(|l| l.ends_for(n.id)) {
        if e.iface.addrs.iter().any(|a| contains(a)) {
            return e.iface.vrf.clone();
        }
        if let Some(s) = e.iface.vlans.iter().find(|s| s.addrs.iter().any(|a| contains(a))) {
            return s.vrf.clone();
        }
    }
    String::new()
}

/// Har enheten rutten just nu, i rätt tabell och med det nästa hoppet?
pub(super) fn route(t: &Topology, enhet: &str, mal: &str, via: &str, run: &Runner) -> Part {
    let n = match l3(t, enhet) {
        Ok(n) => n,
        Err(p) => return p,
    };
    let Ok(hop) = via.parse::<IpAddr>() else {
        return Part::unknown(format!("Nästa hopp {via} är ingen adress."));
    };
    let wanted = if mal == "default" {
        prefix(if hop.is_ipv4() { "0.0.0.0/0" } else { "::/0" })
    } else {
        prefix(mal)
    };
    let Some(wanted) = wanted else {
        return Part::unknown(format!("Ogiltigt mål i testet: {mal}"));
    };
    let cmd = in_node(n, &["ip", "-j", "route", "show", "table", "all"]);
    let mut routes = match read(run, &cmd, enhet).and_then(|s| {
        crate::inspect::parse_routes(&s).map_err(|_| format!("Det gick inte att läsa av {enhet}."))
    }) {
        Ok(r) => r,
        Err(e) => return Part::unknown(e),
    };
    crate::vrf::label_routes(Some(n), &mut routes);
    let vrf = vrf_of(t, n, mal, via);
    let table = if vrf.is_empty() { "main" } else { vrf.as_str() };
    let exact: Vec<_> = routes
        .iter()
        .filter(|r| r.table == table)
        .filter(|r| {
            let dst = match r.dst.as_str() {
                "default" if wanted.0.is_ipv4() => prefix("0.0.0.0/0"),
                "default" => prefix("::/0"),
                d => prefix(d),
            };
            // Standardrutten i fel adressfamilj räknas inte.
            dst == Some(wanted)
                && r.via
                    .parse::<IpAddr>()
                    .map_or(true, |v| v.is_ipv4() == hop.is_ipv4())
        })
        .collect();
    // Bara rutten med lägst kostnad används; en sämre reservrutt räknas inte.
    let best = exact.iter().map(|r| r.metric.unwrap_or(0)).min().unwrap_or(0);
    let exact: Vec<_> = exact
        .into_iter()
        .filter(|r| r.metric.unwrap_or(0) == best)
        .collect();
    let at = if vrf.is_empty() {
        "den vanliga tabellen".to_string()
    } else {
        format!("VRF {vrf}")
    };
    if !exact.is_empty() {
        if let Some(r) = exact.iter().find(|r| r.via.parse::<IpAddr>() == Ok(hop)) {
            let (dev, proto) = (&r.dev, protocol(&r.proto));
            return Part::note(format!(
                "Avläst i {enhet} ({at}): rutten {mal} går via {via} på {dev}, protokoll {proto}."
            ));
        }
        let list: Vec<String> = exact
            .iter()
            .map(|r| {
                let next = if r.via.is_empty() { &r.dev } else { &r.via };
                format!("{next} ({})", protocol(&r.proto))
            })
            .collect();
        let list = list.join(", ");
        return Part::fail(format!(
            "Avläst i {enhet} ({at}): rutten {mal} går via {list}, inte via {via}."
        ));
    }
    // Ingen egen rutt till målet: vart skickar kärnan en adress i det?
    let host = first_host(wanted);
    let mut words = vec!["ip", "-j", "route", "get", host.as_str()];
    if !vrf.is_empty() {
        words.extend(["vrf", vrf.as_str()]);
    }
    let got = run(&in_node(n, &words), Duration::from_secs(20));
    let first = serde_json::from_str::<Value>(&got.stdout)
        .ok()
        .and_then(|v| v.as_array().and_then(|a| a.first().cloned()));
    let next = first.as_ref().and_then(|r| r["gateway"].as_str());
    if got.code == Some(0) && next.and_then(|g| g.parse::<IpAddr>().ok()) == Some(hop) {
        return Part::note(format!(
            "Avläst i {enhet} ({at}): ingen egen rutt till {mal}, men trafik till {host} skickas via {via}."
        ));
    }
    let how = match next {
        Some(g) => format!("skickas via {g}"),
        None if got.code == Some(0) => "går direkt ut på kabeln".to_string(),
        None => "har ingen väg".to_string(),
    };
    Part::fail(format!(
        "Avläst i {enhet} ({at}): ingen rutt till {mal} via {via}, och trafik till {host} {how}."
    ))
}

/// En adress i nätet att fråga kärnan om.
fn first_host((net, len): (IpAddr, u8)) -> String {
    match net {
        // Standardrutten: en adress ur dokumentationsnäten, som aldrig skickas till.
        IpAddr::V4(_) if len == 0 => "203.0.113.1".into(),
        IpAddr::V6(_) if len == 0 => "2001:db8::1".into(),
        IpAddr::V4(a) if len < 32 => std::net::Ipv4Addr::from(u32::from(a) | 1).to_string(),
        IpAddr::V6(a) if len < 128 => std::net::Ipv6Addr::from(u128::from(a) | 1).to_string(),
        a => a.to_string(),
    }
}
