//! BGP EVPN med VXLAN mellan routrar som switchar (leaf och spine), utan fasta
//! grannlistor för VXLAN: FRR lär ut MAC-adresser (typ 2) och vilka VTEP:ar
//! som ska ha utsändningar (typ 3).
//!
//! En router med EVPN får en loopback-adress (VTEP och BGP-adress) och en
//! brygga per VNI med en VXLAN-enhet utan inlärning, och gränssnitten i VNI:t
//! är bryggportar. Överlägget är iBGP mot loopback-adresserna, oftast med
//! spine-routrarna som route reflectors. Underlaget måste nå loopbackarna:
//! OSPF eller IS-IS (loopbacken annonseras av sig själv) eller statiska
//! rutter.
//!
//! Utan gateway är VNI:erna rena L2-nät, och trafik mellan dem går via en
//! router som sitter i båda. Med en distribuerad gateway (`crate::evpn_gw`)
//! routar varje leaf själv, och ARP till kända datorer besvaras av leafen.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::frr::{self, iface_name_ok};
use crate::model::{Node, NodeId, Topology};

pub const DEFAULT_ASN: u32 = 65000;
pub const MAX_VNI: u32 = 16_777_215;
pub const DSTPORT: &str = "4789";

fn no(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// EVPN-inställningarna för en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Evpn {
    /// Loopback-adressen: VTEP och BGP-adress, t.ex. `10.255.0.11`.
    #[serde(default)]
    pub loopback: String,
    /// AS-numret för iBGP (0 = 65000).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub asn: u32,
    /// BGP-grannarnas loopback-adresser (på en leaf: spine-routrarna).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// Route reflector: grannarna är klienter (spine).
    #[serde(default, skip_serializing_if = "no")]
    pub reflector: bool,
    /// VNI:erna med sina portar (tomt på en spine).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vnis: Vec<Vni>,
    /// Distribuerad gateway per VNI, se `crate::evpn_gw`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<crate::evpn_gw::Gateway>,
    /// L3VNI per VRF (bara `tenant` har ett förvalt).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l3vnis: Vec<crate::evpn_gw::L3Vni>,
    /// Gatewayernas gemensamma MAC (tom = `02:00:00:00:00:fe`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub anycast_mac: String,
}

/// Ett L2-nät över VXLAN.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Vni {
    pub vni: u32,
    /// Gränssnitten (även VLAN-undergränssnitt) som sitter i nätet.
    #[serde(default)]
    pub ifaces: Vec<String>,
}

pub fn bridge_name(vni: u32) -> String {
    format!("br{vni}")
}

pub fn vxlan_name(vni: u32) -> String {
    format!("vx{vni}")
}

/// EVPN i en nod, om den kan köra det.
pub fn of(n: &Node) -> Option<&Evpn> {
    n.ns.routing.evpn.as_ref().filter(|_| n.creates_netns())
}

pub fn loopback(e: &Evpn) -> Option<Ipv4Addr> {
    e.loopback
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|a| !a.is_unspecified() && !a.is_multicast() && !a.is_loopback())
}

fn asn(e: &Evpn) -> u32 {
    if e.asn == 0 { DEFAULT_ASN } else { e.asn }
}

/// Går EVPN att bygga? Vanlig BGP i samma router stöds inte.
fn usable(n: &Node) -> Option<(&Evpn, Ipv4Addr)> {
    let e = of(n)?;
    if crate::vrf::bgp_instances(n).next().is_some() {
        return None;
    }
    Some((e, loopback(e)?))
}

/// VNI:erna som går att bygga: (VNI, portar). En port räknas bara en gång.
pub fn vnis(t: &Topology, n: &Node) -> Vec<(u32, Vec<String>)> {
    let Some((e, _)) = usable(n) else {
        return Vec::new();
    };
    let have = frr::interfaces(t, n);
    let mut taken = BTreeSet::new();
    let mut seen = BTreeSet::new();
    e.vnis
        .iter()
        .filter(|v| (1..=MAX_VNI).contains(&v.vni) && seen.insert(v.vni))
        .map(|v| {
            let ifaces = v
                .ifaces
                .iter()
                .map(|i| i.trim().to_string())
                .filter(|i| iface_name_ok(i) && have.iter().any(|h| &h.0 == i) && taken.insert(i.clone()))
                .collect();
            (v.vni, ifaces)
        })
        .collect()
}

/// Kommandona (utan `ip netns exec`) som lägger loopbacken, bryggorna och
/// VXLAN-enheterna.
pub fn plan_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let Some((_, lo)) = usable(n) else {
        return Vec::new();
    };
    let words = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let lo = lo.to_string();
    let mut out = vec![words(&["ip", "addr", "add", &format!("{lo}/32"), "dev", "lo"])];
    for (vni, ifaces) in vnis(t, n) {
        let (br, vx, id) = (bridge_name(vni), vxlan_name(vni), vni.to_string());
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
            DSTPORT,
            "local",
            &lo,
            "nolearning",
        ]));
        out.push(words(&["ip", "link", "set", &vx, "master", &br]));
        out.push(words(&["bridge", "link", "set", "dev", &vx, "learning", "off"]));
        for i in &ifaces {
            out.push(words(&["ip", "link", "set", i, "master", &br]));
        }
        out.push(words(&["ip", "link", "set", &br, "up"]));
        out.push(words(&["ip", "link", "set", &vx, "up"]));
    }
    out
}

/// `bgpd.conf` för EVPN. `None` utan giltig loopback eller med vanlig BGP.
pub fn bgpd_conf(t: &Topology, n: &Node) -> Option<String> {
    let (e, lo) = usable(n)?;
    let name: String = n
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let asn = asn(e);
    let peers: BTreeSet<Ipv4Addr> = e
        .peers
        .iter()
        .filter_map(|p| p.trim().parse().ok())
        .filter(|p| *p != lo)
        .collect();
    let mut out = format!(
        "! Nätlabb: BGP EVPN på {name}.\nhostname {name}\nrouter bgp {asn}\n bgp router-id {lo}\n \
         no bgp default ipv4-unicast\n"
    );
    for p in &peers {
        out.push_str(&format!(
            " neighbor {p} remote-as {asn}\n neighbor {p} update-source {lo}\n neighbor {p} timers 3 9\n \
             neighbor {p} timers connect 3\n"
        ));
    }
    out.push_str(" address-family l2vpn evpn\n");
    for p in &peers {
        out.push_str(&format!("  neighbor {p} activate\n"));
        if e.reflector {
            out.push_str(&format!("  neighbor {p} route-reflector-client\n"));
        }
    }
    if !vnis(t, n).is_empty() {
        out.push_str("  advertise-all-vni\n");
    }
    out.push_str(" exit-address-family\nexit\n");
    out.push_str(&crate::evpn_gw::bgpd_conf(t, n, asn, lo));
    Some(out)
}

// ------------------------------------------------------------------ live

/// Skriptet som frågar nodens `zebra` om VNI:erna och MAC-adresserna.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser EVPN-läget från nodens zebra.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show evpn vni json" -c "show evpn mac vni all json"
"#
}

pub fn show_argv(node: &str) -> Vec<String> {
    ["sh", "-c", show_script(), frr::SHOW_NAME, &frr::node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// En MAC-adress i ett VNI: lokal (på ett gränssnitt) eller bakom en VTEP.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Mac {
    pub mac: String,
    /// Den andra VTEP:ens adress, tom för en lokal adress.
    pub vtep: String,
    /// Gränssnittet för en lokal adress.
    pub iface: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct VniLive {
    pub vni: u32,
    pub vteps: Vec<String>,
    pub macs: Vec<Mac>,
}

/// Tolkar utskriften av [`show_script`]: två JSON-dokument.
pub fn parse_show(out: &str) -> Vec<VniLive> {
    let Some(start) = out.find('{') else {
        return Vec::new();
    };
    let mut found: BTreeMap<u32, VniLive> = BTreeMap::new();
    let docs = serde_json::Deserializer::from_str(&out[start..]).into_iter::<serde_json::Value>();
    for doc in docs.map_while(Result::ok) {
        for (key, v) in doc.as_object().into_iter().flatten() {
            let Ok(vni) = key.parse::<u32>() else {
                continue;
            };
            let x = found.entry(vni).or_insert_with(|| VniLive {
                vni,
                ..VniLive::default()
            });
            for vtep in v["remoteVteps"].as_array().into_iter().flatten() {
                x.vteps.extend(vtep.as_str().map(String::from));
            }
            for (mac, m) in v["macs"].as_object().into_iter().flatten() {
                let text = |k: &str| m[k].as_str().unwrap_or_default().to_string();
                x.macs.push(Mac {
                    mac: mac.clone(),
                    vtep: text("remoteVtep"),
                    iface: text("intf"),
                });
            }
        }
    }
    let mut list: Vec<VniLive> = found.into_values().collect();
    for x in &mut list {
        x.vteps.sort();
        x.macs.sort_by(|a, b| a.mac.cmp(&b.mac));
    }
    list
}

// ------------------------------------------------------------------ kontroll

/// Fel (`true`) och varningar om EVPN.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    let mut loopbacks: BTreeMap<Ipv4Addr, &str> = BTreeMap::new();
    let owned: BTreeSet<Ipv4Addr> = t.nodes.iter().filter_map(of).filter_map(loopback).collect();
    for n in &t.nodes {
        let Some(e) = &n.ns.routing.evpn else { continue };
        let name = &n.name;
        let mut push = |error: bool, m: String| out.push((error, n.id, m));
        if !n.creates_netns() {
            push(
                true,
                format!(
                    "EVPN kräver en router med egen namnrymd, inte `{name}`. Switchar i Nätlabb har ingen egen FRR."
                ),
            );
            continue;
        }
        if crate::vrf::bgp_instances(n).next().is_some() {
            push(
                true,
                format!(
                    "`{name}` har både EVPN och vanlig BGP, vilket inte stöds. Använd OSPF eller IS-IS som underlag."
                ),
            );
        }
        match loopback(e) {
            None => push(
                true,
                format!("EVPN i `{name}` behöver en loopback-adress, t.ex. 10.255.0.1."),
            ),
            Some(lo) => {
                if let Some(other) = loopbacks.insert(lo, name) {
                    push(
                        true,
                        format!("`{name}` och `{other}` har samma loopback-adress ({lo})."),
                    );
                }
            }
        }
        if e.peers.is_empty() {
            push(false, format!("EVPN i `{name}` har inga grannar."));
        }
        for p in &e.peers {
            match p.trim().parse::<Ipv4Addr>() {
                Err(_) => push(
                    true,
                    format!("EVPN-grannen \"{p}\" i `{name}` är ingen IPv4-adress."),
                ),
                Ok(a) if !owned.contains(&a) => push(
                    false,
                    format!("EVPN-grannen {a} i `{name}` är ingen annan routers loopback."),
                ),
                Ok(_) => {}
            }
        }
        if !n.ns.forwarding {
            push(
                false,
                format!("`{name}` kör EVPN men vidarebefordrar inte trafik."),
            );
        }
        let have = frr::interfaces(t, n);
        let mut taken = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for v in &e.vnis {
            let vni = v.vni;
            if !(1..=MAX_VNI).contains(&vni) {
                push(true, format!("VNI {vni} i `{name}` ska vara 1 till {MAX_VNI}."));
            }
            if !seen.insert(vni) {
                push(true, format!("`{name}` har VNI {vni} två gånger."));
            }
            for i in &v.ifaces {
                let i = i.trim();
                let Some((_, addrs)) = have.iter().find(|h| h.0 == i) else {
                    push(
                        true,
                        format!("VNI {vni} i `{name}`: det finns inget gränssnitt {i}."),
                    );
                    continue;
                };
                if !taken.insert(i) {
                    push(true, format!("{i} i `{name}` ligger i flera VNI:er."));
                }
                if addrs.iter().any(|a| !a.trim().is_empty()) {
                    push(
                        true,
                        format!("{i} i `{name}` är en port i VNI {vni} och kan inte ha en egen adress."),
                    );
                }
            }
        }
    }
    out.extend(crate::evpn_gw::problems(t));
    out
}

#[cfg(test)]
mod tests;
