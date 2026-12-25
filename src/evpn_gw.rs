//! Distribuerad gateway för EVPN (symmetrisk IRB): samma gatewayadress och
//! MAC i varje leaf, routing i en VRF per hyresgäst med ett L3VNI mellan
//! leafarna, och ARP-dämpning på VXLAN-portarna. En dator behåller då sin
//! gateway när den flyttar, och trafik mellan två VNI:er routas redan i den
//! första leafen utan någon central router.
//!
//! Varje gatewayat VNI får adressen på sin brygga (`brVNI`, SVI:n), med MAC
//! `Evpn::anycast_mac`. Bryggan ligger i VRF:en (standard `tenant`), som får
//! en egen brygga och VXLAN-enhet för L3VNI:t (standard 50000). FRR lär ut
//! datorernas adresser (typ 2) och näten (typ 5), och en frågande dators ARP
//! besvaras av leafen i stället för att skickas över underlaget
//! (`neigh_suppress`). Leafen lär sig datorns adress när den pratar med sin
//! gateway.
//!
//! En dator som ännu inte har sagt något kan efterfrågas från en annan leaf än
//! sin egen. Den svarar till den gemensamma MAC:en, och svaret stannar i dess
//! egen leaf, som inte har frågat. Därför tar gatewayerna emot även svar som de
//! inte har bett om (`arp_accept`, `accept_untracked_na`): då lär sig leafen
//! adressen och annonserar den.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::evpn::{self, Evpn, MAX_VNI};
use crate::model::{Node, NodeId, Topology};

pub const DEFAULT_VRF: &str = "tenant";
pub const DEFAULT_L3VNI: u32 = 50000;
pub const DEFAULT_MAC: &str = "02:00:00:00:00:fe";
/// Första tabellnumret för VRF:erna (i VRF-området, ovanför de vanliga).
pub const FIRST_TABLE: u32 = 1900;
pub const MAX_TENANTS: usize = 16;

/// Gatewayen för ett VNI.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Gateway {
    pub vni: u32,
    /// Gatewayadresserna med prefix, t.ex. `192.168.10.254/24`.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// VRF:en (tom = `tenant`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrf: String,
}

/// L3VNI:t för en VRF.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct L3Vni {
    pub vrf: String,
    pub vni: u32,
}

fn vrf_name(s: &str) -> &str {
    let s = s.trim();
    if s.is_empty() { DEFAULT_VRF } else { s }
}

/// Anycast-MAC:en, eller `None` om den inte går att använda.
pub fn mac(e: &Evpn) -> Option<String> {
    let s = e.anycast_mac.trim();
    let s = if s.is_empty() { DEFAULT_MAC } else { s };
    let parts: Vec<&str> = s.split(':').collect();
    let bytes: Vec<u8> = parts
        .iter()
        .filter(|p| p.len() == 2)
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    (parts.len() == 6 && bytes.len() == 6 && bytes[0] & 1 == 0 && bytes.iter().any(|b| *b != 0))
        .then(|| s.to_ascii_lowercase())
}

/// En gatewayadress: en värdadress med prefix.
pub fn parse_address(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let (ip, len): (IpAddr, u8) = (ip.parse().ok()?, len.parse().ok()?);
    let ok = match ip {
        IpAddr::V4(a) => {
            let host = if len >= 32 {
                0
            } else {
                u32::from(a) & (u32::MAX >> len)
            };
            (1..=30).contains(&len)
                && host != 0
                && host != u32::MAX >> len
                && !a.is_loopback()
                && !a.is_multicast()
        }
        IpAddr::V6(a) => {
            (1..=127).contains(&len)
                && !a.is_loopback()
                && !a.is_multicast()
                && !a.is_unspecified()
                && !a.is_unicast_link_local()
        }
    };
    ok.then_some((ip, len))
}

/// Ett VNI med gateway i en leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Active {
    pub vni: u32,
    pub vrf: String,
    pub addrs: Vec<(IpAddr, u8)>,
}

/// Nodens VNI:er med gateway, i VNI-ordning.
pub fn active(t: &Topology, n: &Node) -> Vec<Active> {
    let Some(e) = evpn::of(n) else { return Vec::new() };
    let have: BTreeSet<u32> = evpn::vnis(t, n).into_iter().map(|v| v.0).collect();
    let mut found: BTreeMap<u32, Active> = BTreeMap::new();
    for g in &e.gateways {
        let addrs: Vec<(IpAddr, u8)> = g.addresses.iter().filter_map(|a| parse_address(a)).collect();
        let vrf = vrf_name(&g.vrf);
        if have.contains(&g.vni) && !addrs.is_empty() && crate::vrf::check_name(vrf).is_ok() {
            found.entry(g.vni).or_insert_with(|| Active {
                vni: g.vni,
                vrf: vrf.to_string(),
                addrs,
            });
        }
    }
    found.into_values().collect()
}

/// VRF:erna: (namn, L3VNI, tabell).
pub fn tenants(t: &Topology, n: &Node) -> Vec<(String, u32, u32)> {
    let Some(e) = evpn::of(n) else { return Vec::new() };
    let names: BTreeSet<String> = active(t, n).into_iter().map(|a| a.vrf).collect();
    let mut used = BTreeSet::new();
    names
        .into_iter()
        .take(MAX_TENANTS)
        .zip(FIRST_TABLE..)
        .filter_map(|(name, table)| {
            let vni = l3vni(e, &name)?;
            used.insert(vni).then_some((name, vni, table))
        })
        .collect()
}

/// L3VNI:t för en VRF: det angivna, annars 50000 för `tenant`.
pub fn l3vni(e: &Evpn, vrf: &str) -> Option<u32> {
    e.l3vnis
        .iter()
        .find(|l| vrf_name(&l.vrf) == vrf)
        .map(|l| l.vni)
        .or_else(|| (vrf == DEFAULT_VRF).then_some(DEFAULT_L3VNI))
        .filter(|v| (1..=MAX_VNI).contains(v))
}

/// Använder noden IPv6 i någon gateway?
pub fn uses_ipv6(n: &Node) -> bool {
    evpn::of(n).is_some_and(|e| {
        e.gateways
            .iter()
            .flat_map(|g| &g.addresses)
            .any(|a| parse_address(a).is_some_and(|a| a.0.is_ipv6()))
    })
}

/// Kommandona (utan `ip netns exec`) efter [`evpn::plan_argv`]: VRF:erna,
/// L3VNI:erna och gatewayerna.
pub fn plan_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let (Some(e), Some(lo)) = (evpn::of(n), evpn::of(n).and_then(evpn::loopback)) else {
        return Vec::new();
    };
    let (Some(mac), gateways) = (mac(e), active(t, n)) else {
        return Vec::new();
    };
    let tenants = tenants(t, n);
    let words = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let lo = lo.to_string();
    let v6 = gateways.iter().any(|g| g.addrs.iter().any(|a| a.0.is_ipv6()));
    let mut out = Vec::new();
    for (vrf, l3, table) in &tenants {
        let (table, id) = (table.to_string(), l3.to_string());
        let (br, vx) = (evpn::bridge_name(*l3), evpn::vxlan_name(*l3));
        out.push(words(&[
            "ip", "link", "add", "name", vrf, "type", "vrf", "table", &table,
        ]));
        out.push(words(&["ip", "link", "set", vrf, "up"]));
        let tail = ["route", "add", "unreachable", "default", "metric"];
        let metric = [crate::vrf::UNREACHABLE_METRIC, "vrf", vrf];
        out.push(words(&[&["ip"][..], &tail, &metric].concat()));
        if v6 {
            out.push(words(&[&["ip", "-6"][..], &tail, &metric].concat()));
        }
        out.push(words(&[
            "ip",
            "link",
            "add",
            "name",
            &br,
            "type",
            "bridge",
            "stp_state",
            "0",
        ]));
        out.push(words(&["ip", "link", "set", &br, "master", vrf]));
        out.push(words(&[
            "ip",
            "link",
            "add",
            "name",
            &vx,
            "type",
            "vxlan",
            "id",
            &id,
            "dstport",
            evpn::DSTPORT,
            "local",
            &lo,
            "nolearning",
        ]));
        out.push(words(&["ip", "link", "set", &vx, "master", &br]));
        out.push(words(&["bridge", "link", "set", "dev", &vx, "learning", "off"]));
        out.push(words(&["ip", "link", "set", &br, "up"]));
        out.push(words(&["ip", "link", "set", &vx, "up"]));
    }
    for g in &gateways {
        if !tenants.iter().any(|x| x.0 == g.vrf) {
            continue;
        }
        let (br, vx) = (evpn::bridge_name(g.vni), evpn::vxlan_name(g.vni));
        out.push(words(&["ip", "link", "set", &br, "address", &mac]));
        out.push(words(&["ip", "link", "set", &br, "master", &g.vrf]));
        for (ip, len) in &g.addrs {
            let a = format!("{ip}/{len}");
            let mut argv = words(&["ip", "addr", "add", &a, "dev", &br]);
            if ip.is_ipv6() {
                // Alla leafs har samma adress: ingen kontroll av dubbletter.
                argv.push("nodad".into());
            }
            out.push(argv);
        }
        // `-e`: IPv6-nyckeln finns från Linux 5.19.
        for (v6, key) in [
            (false, format!("net.ipv4.conf.{br}.arp_accept=1")),
            (true, format!("net.ipv6.conf.{br}.accept_untracked_na=1")),
        ] {
            if g.addrs.iter().any(|(ip, _)| ip.is_ipv6() == v6) {
                out.push(words(&["sysctl", "-e", "-w", &key]));
            }
        }
        out.push(words(&[
            "bridge",
            "link",
            "set",
            "dev",
            &vx,
            "neigh_suppress",
            "on",
        ]));
    }
    out
}

/// Raderna i `zebra.conf` som knyter varje VRF till sitt L3VNI.
pub fn zebra_conf(t: &Topology, n: &Node) -> String {
    tenants(t, n)
        .into_iter()
        .map(|(vrf, l3, _)| format!("vrf {vrf}\n vni {l3}\nexit-vrf\n"))
        .collect()
}

/// `router bgp AS vrf X` för varje VRF: näten annonseras som typ 5.
pub fn bgpd_conf(t: &Topology, n: &Node, asn: u32, router_id: std::net::Ipv4Addr) -> String {
    let gateways = active(t, n);
    let mut out = String::new();
    for (vrf, _, _) in tenants(t, n) {
        let of_vrf = || gateways.iter().filter(|g| g.vrf == vrf).flat_map(|g| &g.addrs);
        let families = [
            ("ipv4", of_vrf().any(|a| a.0.is_ipv4())),
            ("ipv6", of_vrf().any(|a| a.0.is_ipv6())),
        ];
        out.push_str(&format!(
            "router bgp {asn} vrf {vrf}\n bgp router-id {router_id}\n"
        ));
        for (afi, _) in families.iter().filter(|f| f.1) {
            out.push_str(&format!(
                " address-family {afi} unicast\n  redistribute connected\n exit-address-family\n"
            ));
        }
        out.push_str(" address-family l2vpn evpn\n");
        for (afi, _) in families.iter().filter(|f| f.1) {
            out.push_str(&format!("  advertise {afi} unicast\n"));
        }
        out.push_str(" exit-address-family\nexit\n");
    }
    out
}

/// Näten som `n` routar till: de egna VNI:erna med gateway och de andra
/// leafarnas i samma VRF:er (dit går trafiken med L3VNI:t).
pub fn routed(t: &Topology, n: &Node) -> Vec<Active> {
    let mine: BTreeSet<String> = active(t, n).into_iter().map(|a| a.vrf).collect();
    let mut found: BTreeMap<(String, u32), Active> = BTreeMap::new();
    for a in t.nodes.iter().flat_map(|x| active(t, x)) {
        if mine.contains(&a.vrf) {
            found.entry((a.vrf.clone(), a.vni)).or_insert(a);
        }
    }
    found.into_values().collect()
}

/// Gatewayen på `node`s gränssnitt `ifname` (`brVNI`): adresserna och MAC:en.
pub fn end_of(t: &Topology, node: NodeId, ifname: &str) -> Option<(Vec<(IpAddr, u8)>, String)> {
    let n = t.node(node)?;
    let e = evpn::of(n)?;
    let g = routed(t, n)
        .into_iter()
        .find(|g| evpn::bridge_name(g.vni) == ifname)?;
    Some((g.addrs, mac(e)?))
}

/// Alla gatewayadresser i ritningen (för adressförslagen).
pub fn addresses(t: &Topology) -> Vec<String> {
    t.nodes
        .iter()
        .filter_map(evpn::of)
        .flat_map(|e| &e.gateways)
        .flat_map(|g| g.addresses.clone())
        .collect()
}

/// Det som ska vara lika i alla leafs: adresserna, MAC:en och VRF:en.
type Shared = (Vec<(IpAddr, u8)>, String, String);

/// Fel (`true`) och varningar om gatewayerna.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    // VNI -> gatewayen i den första leafen: (adresser, MAC, VRF) och leafen.
    let mut first: BTreeMap<u32, (Shared, &str)> = BTreeMap::new();
    let mut l3_of: BTreeMap<String, u32> = BTreeMap::new();
    let l2: BTreeSet<u32> = t
        .nodes
        .iter()
        .filter_map(evpn::of)
        .flat_map(|e| e.vnis.iter().map(|v| v.vni))
        .collect();
    for n in &t.nodes {
        let Some(e) = evpn::of(n) else { continue };
        if e.gateways.is_empty() {
            continue;
        }
        let name = n.name.as_str();
        let mut push = |error: bool, m: String| out.push((error, n.id, m));
        let Some(anycast) = mac(e) else {
            push(
                true,
                format!("Gatewayens MAC i `{name}` ska vara en unicastadress, t.ex. {DEFAULT_MAC}."),
            );
            continue;
        };
        if !n.ns.vrfs.is_empty() {
            push(
                true,
                format!("`{name}` har både egna VRF:er och EVPN-gateway, vilket inte stöds."),
            );
        }
        let vnis: BTreeSet<u32> = e.vnis.iter().map(|v| v.vni).collect();
        let mut seen = BTreeSet::new();
        for g in &e.gateways {
            let vni = g.vni;
            if !seen.insert(vni) {
                push(true, format!("`{name}` har två gatewayer för VNI {vni}."));
            }
            if !vnis.contains(&vni) {
                push(
                    false,
                    format!("`{name}` har en gateway för VNI {vni} men inte VNI:t, så den byggs inte."),
                );
            }
            let vrf = vrf_name(&g.vrf);
            if let Err(m) = crate::vrf::check_name(vrf) {
                push(true, m);
            }
            if g.addresses.is_empty() {
                push(true, format!("Gatewayen för VNI {vni} i `{name}` saknar adress."));
            }
            for a in &g.addresses {
                if parse_address(a).is_none() {
                    push(
                        true,
                        format!(
                            "Gatewayadressen \"{a}\" i `{name}` ska vara en värdadress med prefix, t.ex. \
                             192.168.10.254/24."
                        ),
                    );
                }
            }
            match l3vni(e, vrf) {
                None => push(
                    true,
                    format!("VRF {vrf} i `{name}` behöver ett L3VNI (bara `{DEFAULT_VRF}` har ett förvalt)."),
                ),
                Some(l3) => {
                    if l2.contains(&l3) {
                        push(true, format!("L3VNI {l3} i `{name}` används redan som L2-VNI."));
                    }
                    if *l3_of.entry(vrf.to_string()).or_insert(l3) != l3 {
                        push(true, format!("VRF {vrf} har olika L3VNI i olika leafs."));
                    }
                }
            }
            let mut addrs: Vec<(IpAddr, u8)> = g.addresses.iter().filter_map(|a| parse_address(a)).collect();
            addrs.sort();
            let mine = (addrs, anycast.clone(), vrf.to_string());
            let entry = first.entry(vni).or_insert_with(|| (mine.clone(), name));
            if entry.0 != mine {
                let other = entry.1;
                push(
                    true,
                    format!(
                        "VNI {vni} har olika gateway i `{other}` och `{name}`: adresserna, MAC:en och VRF:en \
                         ska vara desamma i alla leafs."
                    ),
                );
            }
        }
        let l3s: Vec<u32> = tenants(t, n).into_iter().map(|x| x.1).collect();
        let wanted: BTreeSet<String> = active(t, n).into_iter().map(|a| a.vrf).collect();
        if l3s.len() < wanted.len() {
            push(
                true,
                format!("Två VRF:er i `{name}` har samma L3VNI eller saknar ett."),
            );
        }
    }
    // En dator får inte ha gatewayens adress.
    let gateways: BTreeSet<IpAddr> = addresses(t)
        .iter()
        .filter_map(|a| parse_address(a))
        .map(|a| a.0)
        .collect();
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            for a in &ep.iface.addrs {
                let ip = a.split('/').next().and_then(|a| a.trim().parse::<IpAddr>().ok());
                if let Some(ip) = ip.filter(|ip| gateways.contains(ip)) {
                    let who = t.node(ep.node).map_or("?", |n| n.name.as_str());
                    out.push((
                        true,
                        ep.node,
                        format!("`{who}` har adressen {ip}, som är EVPN-gatewayens."),
                    ));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
