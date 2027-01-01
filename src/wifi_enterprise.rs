//! WPA2- och WPA3-Enterprise: varje användare loggar in med eget namn och
//! lösenord mot labbets RADIUS-server (`crate::radius`).
//!
//! ```text
//! dator  ~~~  accesspunkt (hostapd, adress på br0)  ---  RADIUS-server
//!      PEAP-MSCHAPv2                                  FreeRADIUS
//! ```
//!
//! Servern får ett certifikat från labbets CA (`crate::webcert`) med namnet
//! [`SERVER_NAME`], och datorn kontrollerar både utfärdaren och namnet innan
//! den skickar något. Det går inte att stänga av: utan kontrollen kan vem som
//! helst med samma nätnamn ta emot användarens inloggning.
//!
//! Har en användare ett VLAN i RADIUS-servern hamnar datorn i det
//! (`dynamic_vlan`), annars i nätets eget. hostapd godtar bara svar med
//! Message-Authenticator, som FreeRADIUS skickar med varje EAP-svar.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, Topology};
use crate::wifi::{self, ApConfig, Security, WifiLogin};

/// Namnet i serverns certifikat, som datorn kräver.
pub const SERVER_NAME: &str = "radius.natlabb";

/// Accesspunktens väg till RADIUS-servern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Radius {
    /// Accesspunktens adress på bryggan, t.ex. `10.0.0.251/24`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// Serverns IPv4-adress, i samma nät.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server: String,
    /// Delad hemlighet. Tom = [`crate::radius::DEFAULT_SECRET`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret: String,
}

/// [`Radius`] med giltiga värden.
pub struct Config<'a> {
    pub address: (Ipv4Addr, u8),
    pub server: Ipv4Addr,
    pub secret: &'a str,
}

/// Har något av accesspunktens nät Enterprise-skydd?
pub fn needed(c: &ApConfig) -> bool {
    c.nets().iter().any(|n| n.security.enterprise())
}

pub fn config(c: &ApConfig) -> Option<Config<'_>> {
    let r = c.radius.as_ref()?;
    Some(Config {
        address: crate::dot1x::address(&r.address)?,
        server: r.server.trim().parse().ok()?,
        secret: crate::radius::secret_or_default(&r.secret),
    })
}

/// RADIUS-servern (nod och tjänstens nummer) som accesspunkten frågar.
pub fn server<'a>(t: &'a Topology, c: &ApConfig) -> Option<(&'a Node, usize)> {
    let ip = config(c).filter(|_| needed(c))?.server;
    t.nodes.iter().find_map(|m| {
        let i = m.ns.services.iter().position(crate::radius::is_radius)?;
        crate::radius::addresses(t, m).contains(&ip).then_some((m, i))
    })
}

/// Accesspunkterna med Enterprise-nät.
pub fn aps(t: &Topology) -> impl Iterator<Item = (&Node, &ApConfig)> {
    t.nodes
        .iter()
        .filter_map(|n| Some((n, wifi::ap(n).filter(|c| needed(c))?)))
}

/// Har ritningen något Enterprise-nät?
pub fn involved(t: &Topology) -> bool {
    aps(t).next().is_some()
}

/// Frågar någon accesspunkt tjänsten `index` på noden `id`?
pub fn is_server(t: &Topology, id: NodeId, index: usize) -> bool {
    aps(t).any(|(_, c)| server(t, c).is_some_and(|(m, i)| m.id == id && i == index))
}

/// Frågar någon accesspunkt noden `id`?
pub fn is_server_node(t: &Topology, id: NodeId) -> bool {
    aps(t).any(|(_, c)| server(t, c).is_some_and(|(m, _)| m.id == id))
}

/// VLAN:en som serverns användare kan hamna i.
pub fn user_vlans(t: &Topology, c: &ApConfig) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    if let Some((m, i)) = server(t, c) {
        for v in m.ns.services[i].accounts.iter().filter_map(|a| a.vlan) {
            if crate::nac::vlan_ok(v) && !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

/// Alla VLAN som accesspunkten behöver bryggor för: nätens och användarnas.
pub fn vlans(t: &Topology, c: &ApConfig) -> Vec<u16> {
    let mut out = c.vlans();
    for v in user_vlans(t, c) {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// VLAN:et för datorn som loggar in som `login`, om servern ger ett.
pub fn account_vlan(t: &Topology, c: &ApConfig, login: &WifiLogin) -> Option<u16> {
    let (m, i) = server(t, c)?;
    m.ns.services[i]
        .accounts
        .iter()
        .find(|a| a.name.trim() == login.user.trim())
        .and_then(|a| a.vlan)
        .filter(|v| crate::nac::vlan_ok(*v))
}

/// Gränssnittet för nät `index`.
fn net_iface(index: usize) -> String {
    if index == 0 {
        wifi::AP_IFACE.to_string()
    } else {
        crate::wifi_roam::bss_iface(index)
    }
}

/// Filen som säger vilken brygga varje användar-VLAN hör till, för nät `index`.
pub fn vlan_file(c: &ApConfig, index: usize, vlans: &[u16]) -> String {
    let iface = net_iface(index);
    vlans
        .iter()
        .map(|v| format!("{v} {iface}.{v} {}\n", c.vlan_bridge(*v)))
        .collect()
}

/// Är texten en VLAN-fil av planens form?
pub fn vlan_file_ok(text: &str) -> bool {
    text.lines().all(|l| {
        let mut f = l.split(' ');
        let (Some(v), Some(port), Some(bridge), None) = (f.next(), f.next(), f.next(), f.next()) else {
            return false;
        };
        v.parse::<u16>().is_ok()
            && port.starts_with(wifi::AP_IFACE)
            && crate::frr::iface_name_ok(port)
            && bridge.starts_with(wifi::VLAN_BRIDGE)
            && crate::frr::iface_name_ok(bridge)
    })
}

/// Raderna i `hostapd.conf` för ett Enterprise-nät. `dynamic` säger om
/// användarna kan få VLAN.
pub fn hostapd_lines(n: &Node, c: &ApConfig, security: Security, index: usize, dynamic: bool) -> String {
    let (mgmt, pmf) = match security {
        Security::Wpa3Enterprise => ("WPA-EAP-SHA256", 2),
        _ => ("WPA-EAP", 1),
    };
    let mut out = format!("wpa=2\nwpa_key_mgmt={mgmt}\nrsn_pairwise=CCMP\nieee80211w={pmf}\nieee8021x=1\n");
    // Utan giltiga uppgifter säger `wifi::ap` nej, så de finns här.
    if let Some(r) = config(c) {
        // nas_identifier är högst 48 byte.
        let name: String = n.name.chars().take(32).collect();
        out.push_str(&format!(
            "own_ip_addr={}\nnas_identifier={name}-{index}\nauth_server_addr={}\nauth_server_port=1812\n\
             auth_server_shared_secret={}\n",
            r.address.0, r.server, r.secret
        ));
    }
    if dynamic {
        out.push_str(&format!(
            "dynamic_vlan=1\nvlan_file={}/vlan{index}\n",
            wifi::node_dir(&n.name)
        ));
    }
    out
}

/// Raderna i datorns `wpa_supplicant`-konfiguration. Lösenordet skrivs som
/// NT-hash, som för 802.1X på kabel.
pub fn supplicant_lines(security: Security, login: &WifiLogin) -> String {
    let (mgmt, pmf) = match security {
        Security::Wpa3Enterprise => ("WPA-EAP-SHA256", 2),
        _ => ("WPA-EAP", 1),
    };
    let user = login.user.trim();
    let user = if crate::mail::account_ok(user) { user } else { "" };
    let password = if crate::postgres::password_ok(&login.password) {
        login.password.as_str()
    } else {
        crate::mail::DEFAULT_PASSWORD
    };
    format!(
        "  key_mgmt={mgmt}\n  proto=RSN\n  ieee80211w={pmf}\n  eap=PEAP\n  identity=\"{user}\"\n  \
         password=hash:{}\n  phase2=\"auth=MSCHAPV2\"\n  ca_cert=\"{}\"\n  domain_match=\"{SERVER_NAME}\"\n",
        crate::fileserver::nt_hash(password),
        crate::webcert::CA_FILE
    )
}

/// Varningar och fel. `true` stoppar bygget.
pub fn problems(t: &Topology, out: &mut Vec<(bool, NodeId, String)>) {
    for n in &t.nodes {
        let Some(c) = n.ns.ap.as_ref().filter(|c| needed(c)) else {
            continue;
        };
        let name = &n.name;
        let Some(r) = config(c) else {
            out.push((
                true,
                n.id,
                format!(
                    "Accesspunkten {name}: Enterprise-skyddet behöver accesspunktens adress (t.ex. \
                     10.0.0.251/24) och RADIUS-serverns adress."
                ),
            ));
            continue;
        };
        let secret = c.radius.as_ref().map_or("", |r| r.secret.trim());
        if !secret.is_empty() && !crate::radius::secret_ok(secret) {
            out.push((
                false,
                n.id,
                format!(
                    "Accesspunkten {name}: den delade hemligheten får bara ha bokstäver, siffror och . _ - \
                     (högst 64)."
                ),
            ));
        }
        let mask = u32::MAX.checked_shl(32 - u32::from(r.address.1)).unwrap_or(0);
        if u32::from(r.address.0) & mask != u32::from(r.server) & mask {
            out.push((
                false,
                n.id,
                format!(
                    "Accesspunkten {name}: RADIUS-servern ligger inte i samma nät som accesspunktens adress."
                ),
            ));
        }
        // Accesspunktens adress ligger otaggad på bryggan.
        for l in t.links_of(n.id).filter(|l| !l.is_radio()) {
            let Some((_, peer)) = l.ends_for(n.id) else {
                continue;
            };
            let Some(sw) = t
                .node(peer.node)
                .filter(|s| s.kind == crate::model::NodeKind::Switch)
            else {
                continue;
            };
            if matches!(peer.iface.vlan, crate::model::VlanMode::Trunk(_)) && peer.iface.native_vlan.is_none()
            {
                out.push((
                    false,
                    sw.id,
                    format!(
                        "{}: porten {} mot accesspunkten {name} har inget native-VLAN, så accesspunkten når \
                         inte RADIUS-servern otaggat.",
                        sw.name, peer.iface.name
                    ),
                ));
            }
        }
        match server(t, c) {
            None => out.push((
                false,
                n.id,
                format!(
                    "Accesspunkten {name}: ingen RADIUS-server har adressen {}, så ingen kan logga in.",
                    r.server
                ),
            )),
            Some((m, i)) => {
                if crate::machines::machine_of(t, m.id) != crate::machines::machine_of(t, n.id) {
                    out.push((
                        true,
                        n.id,
                        format!(
                            "Accesspunkten {name}: RADIUS-servern {} måste ligga på samma dator, annars har \
                             datorerna inte labbets CA.",
                            m.name
                        ),
                    ));
                }
                if m.ns.services[i].radius_secret.trim() != secret {
                    out.push((
                        false,
                        n.id,
                        format!(
                            "Accesspunkten {name}: den delade hemligheten är inte densamma som på {}.",
                            m.name
                        ),
                    ));
                }
                if !crate::radius::installed() {
                    out.push((
                        false,
                        n.id,
                        "FreeRADIUS eller openssl är inte installerat, så ingen kan logga in med Enterprise. \
                         Installera paketen freeradius och openssl."
                            .into(),
                    ));
                }
                for s in wifi::stations(t, n.id) {
                    let user = s.login.user.trim();
                    if !c.net(&s.login.ssid).is_some_and(|x| x.security.enterprise()) {
                        continue;
                    }
                    let pc = &s.node.name;
                    if user.is_empty() {
                        out.push((
                            false,
                            s.node.id,
                            format!("{pc}: nätet kräver ett användarnamn, så datorn kommer inte in."),
                        ));
                    } else if !crate::mail::accounts(&m.ns.services[i])
                        .iter()
                        .any(|a| a.0 == user)
                    {
                        out.push((
                            false,
                            s.node.id,
                            format!("{pc}: kontot finns inte på RADIUS-servern {}.", m.name),
                        ));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "wifi_enterprise_tests.rs"]
mod tests;
