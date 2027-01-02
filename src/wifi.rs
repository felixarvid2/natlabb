//! Trådlöst nät: accesspunkter (`hostapd`) och trådlösa datorer
//! (`wpa_supplicant`) på simulerade radiokort (`mac80211_hwsim`).
//!
//! En accesspunkt är en värd (egen namnrymd och brygga `br0`) med
//! [`ApConfig`]. Kablarna till den sitter i bryggan. En trådlös dator är en
//! vanlig länk till accesspunkten där datorns ände har [`WifiLogin`]: ingen
//! veth byggs, utan datorn får ett eget radiokort.
//!
//! # Datorns egna wifi-kort rörs aldrig
//!
//! - Radiokorten skapas av det här programmet (`natlabb wifi-radio add`, ett
//!   generiskt netlink-anrop) inne i accesspunktens namnrymd, aldrig i datorns.
//!   Programmet vägrar i datorns egen namnrymd. NetworkManager och andra
//!   program på datorn ser därför aldrig korten, inte ens ett ögonblick.
//! - Kärnans modul laddas med `radios=0`, och bara om den inte redan finns. Den
//!   laddas aldrig ur och aldrig om.
//! - `iw` körs bara av fasta skript mot kort som heter `nl-<nod>` och vars
//!   drivrutin är `mac80211_hwsim`.
//! - Korten försvinner med accesspunktens namnrymd. Nedrivningen tar ändå bort
//!   dem ett och ett först: tas en trådlös dators namnrymd bort medan kortet
//!   finns flyttar kärnan det till datorns egen namnrymd.
//!
//! Alla kort som skapas i samma namnrymd hör till samma radiogrupp i kärnan,
//! även efter att de flyttats. Alla kort i en roaminggrupp skapas därför i den
//! första accesspunktens namnrymd, så att en dator hör alla accesspunkter i sin
//! grupp men aldrig andra gruppers eller labbs. En accesspunkt utan grupp är en
//! egen grupp. Flera nätnamn och roaming finns i [`crate::wifi_roam`].
//!
//! Lösenorden står bara i filer (0600) under `/run/natlabb/wifi/<nod>/`.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::{Appliance, Link, Node, NodeId, NodeKind, Topology};
use crate::services::base64;

pub const RUN_DIR: &str = "/run/natlabb/wifi";
/// Underkommandot i `natlabb` som skapar och tar bort radiokort.
pub const COMMAND: &str = "wifi-radio";
pub const PREFLIGHT_NAME: &str = "natlabb-wifi-check";
pub const SETUP_NAME: &str = "natlabb-wifi";
pub const MOVE_NAME: &str = "natlabb-wifi-move";
pub const IFACE_NAME: &str = "natlabb-wifi-iface";
pub const AP_NAME: &str = "natlabb-wifi-ap";
pub const STA_NAME: &str = "natlabb-wifi-sta";
pub const STOP_NAME: &str = "natlabb-wifi-stop";
pub const SHOW_NAME: &str = "natlabb-wifi-show";
/// Accesspunktens radiogränssnitt.
pub const AP_IFACE: &str = "wlan0";
/// Bryggan för ett SSID med VLAN.
pub const VLAN_BRIDGE: &str = "wlanbr";
/// Så många nätnamn kan en accesspunkt ha.
pub const MAX_SSIDS: usize = 4;
/// Lösenordet en ny accesspunkt får.
pub const DEFAULT_PASSWORD: &str = "natlabb123";
pub const DEFAULT_SSID: &str = "natlabb";
/// Kanalerna som går att välja: 2,4 GHz och de fyra lägsta på 5 GHz.
pub const CHANNELS: [u8; 15] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 40, 44, 48];

/// Skyddet på ett SSID.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    #[default]
    Wpa2,
    Wpa3,
    Open,
    #[serde(rename = "wpa2-enterprise")]
    Wpa2Enterprise,
    #[serde(rename = "wpa3-enterprise")]
    Wpa3Enterprise,
}

impl Security {
    pub const ALL: [Security; 5] = [
        Security::Wpa2,
        Security::Wpa3,
        Security::Open,
        Security::Wpa2Enterprise,
        Security::Wpa3Enterprise,
    ];

    /// Loggar alla in med samma lösenord?
    pub fn shared_key(self) -> bool {
        matches!(self, Security::Wpa2 | Security::Wpa3)
    }

    /// Loggar var och en in med eget konto (802.1X)?
    pub fn enterprise(self) -> bool {
        matches!(self, Security::Wpa2Enterprise | Security::Wpa3Enterprise)
    }

    pub fn label(self) -> &'static str {
        match self {
            Security::Wpa2 => "WPA2-PSK",
            Security::Wpa3 => "WPA3-SAE",
            Security::Open => "öppet",
            Security::Wpa2Enterprise => "WPA2-Enterprise",
            Security::Wpa3Enterprise => "WPA3-Enterprise",
        }
    }
}

/// Accesspunktens inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct ApConfig {
    pub ssid: String,
    pub security: Security,
    /// Lösenordet (8 till 63 tecken, tomt = `natlabb123`). Används inte på ett
    /// öppet nät.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    pub channel: u8,
    /// VLAN på kablarna för det trådlösa nätet. `None` = otaggat.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// Nätnamnet skickas inte ut (dolt nät).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    /// Datorerna i nätet når inte varandra genom accesspunkten.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub isolate: bool,
    /// Fler nätnamn utöver det första (högst [`MAX_SSIDS`] allt som allt).
    #[serde(rename = "ssids", skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<Ssid>,
    /// Roaminggrupp. Accesspunkter med samma grupp hörs av samma datorer. Tom =
    /// ingen grupp.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// Snabb övergång (802.11r) i gruppen.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fast: bool,
    /// RADIUS-servern för näten med Enterprise-skydd.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radius: Option<crate::wifi_enterprise::Radius>,
}

/// Ett nätnamn utöver accesspunktens första.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Ssid {
    pub ssid: String,
    pub security: Security,
    /// Som [`ApConfig::password`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub isolate: bool,
}

/// Ett av accesspunktens nät, det första eller ett extra.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net<'a> {
    /// 0 är det första.
    pub index: usize,
    pub ssid: &'a str,
    pub security: Security,
    pub password: &'a str,
    pub vlan: Option<u16>,
    pub hidden: bool,
    pub isolate: bool,
}

impl<'a> Net<'a> {
    /// Lösenordet som används.
    pub fn key(&self) -> &'a str {
        if self.password.is_empty() {
            DEFAULT_PASSWORD
        } else {
            self.password
        }
    }
}

impl Default for ApConfig {
    fn default() -> Self {
        ApConfig {
            ssid: DEFAULT_SSID.into(),
            security: Security::Wpa2,
            password: String::new(),
            channel: 6,
            vlan: None,
            hidden: false,
            isolate: false,
            extra: Vec::new(),
            group: String::new(),
            fast: false,
            radius: None,
        }
    }
}

impl ApConfig {
    /// Lösenordet som används.
    pub fn key(&self) -> &str {
        if self.password.is_empty() {
            DEFAULT_PASSWORD
        } else {
            &self.password
        }
    }

    /// Alla nät som accesspunkten sänder, det första först.
    pub fn nets(&self) -> Vec<Net<'_>> {
        let mut out = vec![Net {
            index: 0,
            ssid: &self.ssid,
            security: self.security,
            password: &self.password,
            vlan: self.vlan,
            hidden: self.hidden,
            isolate: self.isolate,
        }];
        out.extend(self.extra.iter().enumerate().map(|(i, s)| Net {
            index: i + 1,
            ssid: &s.ssid,
            security: s.security,
            password: &s.password,
            vlan: s.vlan,
            hidden: s.hidden,
            isolate: s.isolate,
        }));
        out
    }

    /// Nätet som en dator med valet `ssid` loggar in på (tomt = det första).
    pub fn net(&self, ssid: &str) -> Option<Net<'_>> {
        let nets = self.nets();
        if ssid.is_empty() {
            return nets.first().copied();
        }
        nets.into_iter().find(|n| n.ssid == ssid)
    }

    /// Roaminggruppen utan blanktecken runt om.
    pub fn group(&self) -> &str {
        self.group.trim()
    }

    /// VLAN:en i näten, en gång var och i nätens ordning.
    pub fn vlans(&self) -> Vec<u16> {
        let mut out: Vec<u16> = Vec::new();
        for v in self.nets().iter().filter_map(|n| n.vlan) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
        out
    }

    /// Bryggan för nät med VLAN `vid`.
    pub fn vlan_bridge(&self, vid: u16) -> String {
        if self.vlan == Some(vid) {
            VLAN_BRIDGE.into()
        } else {
            format!("{VLAN_BRIDGE}{vid}")
        }
    }
}

/// Datorns ände av en trådlös länk.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct WifiLogin {
    /// Lösenordet datorn använder. Tomt = accesspunktens.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Nätet datorn loggar in på. Tomt = accesspunktens första.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ssid: String,
    /// Användarnamnet i ett nät med Enterprise-skydd.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
}

/// Ett lösenord för WPA2 eller WPA3 som går att skriva i båda konfigurationerna.
pub fn password_ok(s: &str) -> bool {
    (8..=63).contains(&s.len())
        && s.chars()
            .all(|c| (' '..='~').contains(&c) && !matches!(c, '"' | '\\'))
}

pub fn ssid_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && !s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\'))
}

/// Är noden en accesspunkt med inställningar som går att bygga?
pub fn ap(n: &Node) -> Option<&ApConfig> {
    let c = n.ns.ap.as_ref()?;
    (n.kind == NodeKind::Host
        && n.creates_netns()
        && CHANNELS.contains(&c.channel)
        && c.extra.len() < MAX_SSIDS
        && c.nets().iter().all(|x| {
            ssid_ok(x.ssid)
                && (!x.security.shared_key() || password_ok(x.key()))
                && x.vlan.is_none_or(|v| (1..=4094).contains(&v))
        })
        && (!crate::wifi_enterprise::needed(c) || crate::wifi_enterprise::config(c).is_some())
        && !crate::wifi_roam::duplicate_ssid(c))
    .then_some(c)
}

/// Kan noden vara en trådlös dator?
pub fn can_be_station(n: &Node) -> bool {
    matches!(n.kind, NodeKind::Pc | NodeKind::Router)
}

/// En trådlös dator hos en accesspunkt.
pub struct Station<'a> {
    pub link: &'a Link,
    pub node: &'a Node,
    /// Gränssnittets namn på datorn.
    pub iface: &'a str,
    pub login: &'a WifiLogin,
}

/// Datorerna som kopplar upp sig mot accesspunkten `ap`, i länkordning. En
/// dator räknas en gång: bara dess första trådlösa länk byggs.
pub fn stations<'a>(t: &'a Topology, ap: NodeId) -> Vec<Station<'a>> {
    let mut seen: Vec<NodeId> = Vec::new();
    let mut out = Vec::new();
    for link in t.links.iter().filter(|l| l.is_radio()) {
        let Some((me, peer)) = link.ends_for(ap) else {
            continue;
        };
        let (Some(login), None) = (&peer.iface.wifi, &me.iface.wifi) else {
            continue;
        };
        let Some(node) = t.node(peer.node).filter(|n| can_be_station(n)) else {
            continue;
        };
        let first = t
            .links_of(node.id)
            .find(|l| l.is_radio())
            .is_some_and(|l| l.id == link.id);
        if first && !seen.contains(&node.id) && crate::dot1x::iface_ok(&peer.iface.name) {
            seen.push(node.id);
            out.push(Station {
                link,
                node,
                iface: &peer.iface.name,
                login,
            });
        }
    }
    out
}

/// Har ritningen något trådlöst att bygga?
pub fn involved(t: &Topology) -> bool {
    t.nodes.iter().any(|n| ap(n).is_some())
}

/// Allt som påverkar det trådlösa nätet. Ändras det byggs hela det trådlösa
/// om: radiokorten hör till accesspunktens namnrymd.
pub fn signature(t: &Topology) -> String {
    let mut out = String::new();
    for n in t.nodes.iter().filter(|n| ap(n).is_some()) {
        out.push_str(&format!("{} {} {:?};", n.id, n.name, n.ns.ap));
        if let Some(c) = ap(n) {
            out.push_str(&format!("{:?};", crate::wifi_enterprise::user_vlans(t, c)));
        }
        for s in stations(t, n.id) {
            out.push_str(&format!(
                "{} {} {} {:?};",
                s.link.id, s.node.name, s.iface, s.login
            ));
        }
    }
    out
}

/// Radiokortets namn i kärnan.
pub fn phy_name(node: &str) -> String {
    format!("nl-{node}")
}

pub fn phy_ok(phy: &str) -> bool {
    phy.strip_prefix("nl-").is_some_and(crate::frr::iface_name_ok)
}

pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| crate::frr::iface_name_ok(node) && node != "." && node != "..")
}

/// `hostapd.conf` för accesspunkten. `dynamic` säger om användarna i ett
/// Enterprise-nät kan få VLAN.
pub fn hostapd_conf(n: &Node, c: &ApConfig, dynamic: bool) -> String {
    let dir = node_dir(&n.name);
    let bridge = |vlan: Option<u16>| match vlan {
        Some(v) => c.vlan_bridge(v),
        None => n.ns.bridge_name().to_string(),
    };
    let mode = if c.channel > 14 { "a" } else { "g" };
    let mut out = String::new();
    for net in c.nets() {
        if net.index == 0 {
            out.push_str(&format!(
                "# Nätlabb: accesspunkten.\ninterface={AP_IFACE}\ndriver=nl80211\nbridge={}\n\
                 ctrl_interface={dir}/ctrl\nssid={}\nhw_mode={mode}\nchannel={}\nieee80211n=1\nwmm_enabled=1\n\
                 auth_algs=1\n",
                bridge(net.vlan),
                net.ssid,
                c.channel
            ));
        } else {
            out.push_str(&format!(
                "bss={}\nbridge={}\nctrl_interface={dir}/ctrl\nssid={}\nwmm_enabled=1\nauth_algs=1\n",
                crate::wifi_roam::bss_iface(net.index),
                bridge(net.vlan),
                net.ssid
            ));
        }
        let fast = c.fast && !c.group().is_empty() && net.security.shared_key();
        match net.security {
            Security::Open => {}
            Security::Wpa2 => out.push_str(&format!(
                "wpa=2\nwpa_key_mgmt=WPA-PSK{}\nrsn_pairwise=CCMP\nwpa_passphrase={}\n",
                if fast { " FT-PSK" } else { "" },
                net.key()
            )),
            Security::Wpa3 => out.push_str(&format!(
                "wpa=2\nwpa_key_mgmt=SAE{}\nrsn_pairwise=CCMP\nieee80211w=2\nsae_password={}\n",
                if fast { " FT-SAE" } else { "" },
                net.key()
            )),
            Security::Wpa2Enterprise | Security::Wpa3Enterprise => out.push_str(
                &crate::wifi_enterprise::hostapd_lines(n, c, net.security, net.index, dynamic),
            ),
        }
        if crate::wifi_roam::fixed_bssid(c) {
            out.push_str(&format!(
                "bssid={}\n",
                crate::wifi_roam::bssid(&n.name, net.index)
            ));
        }
        if net.hidden {
            out.push_str("ignore_broadcast_ssid=1\n");
        }
        if net.isolate {
            out.push_str("ap_isolate=1\n");
        }
        if fast {
            out.push_str(&crate::wifi_roam::ft_conf(n, c, &net));
        }
    }
    out
}

/// `wpa_supplicant`-konfigurationen för en trådlös dator. `roam` är det som
/// behövs när accesspunkten ingår i en roaminggrupp.
pub fn supplicant_conf(
    node: &str,
    c: &ApConfig,
    login: &WifiLogin,
    roam: Option<&crate::wifi_roam::Roaming>,
) -> String {
    let dir = node_dir(node);
    // Ett nät som inte finns ger en dator som inte kommer in (validate säger till).
    let net = c.net(&login.ssid).unwrap_or(Net {
        ssid: &login.ssid,
        ..c.nets()[0]
    });
    let password = if login.password.is_empty() {
        net.key()
    } else {
        &login.password
    };
    let fast = if roam.is_some_and(|r| r.fast) && net.security.shared_key() {
        "FT-"
    } else {
        ""
    };
    let security = match net.security {
        Security::Open => "  key_mgmt=NONE\n".to_string(),
        Security::Wpa2 => {
            let mgmt = if fast.is_empty() { "WPA-PSK" } else { "FT-PSK" };
            format!("  key_mgmt={mgmt}\n  proto=RSN\n  psk=\"{password}\"\n")
        }
        Security::Wpa3 => {
            format!("  key_mgmt={fast}SAE\n  ieee80211w=2\n  sae_password=\"{password}\"\n")
        }
        Security::Wpa2Enterprise | Security::Wpa3Enterprise => {
            crate::wifi_enterprise::supplicant_lines(net.security, login)
        }
    };
    let mut more = String::new();
    if net.hidden {
        more.push_str("  scan_ssid=1\n");
    }
    let mut freqs = frequency(c.channel).to_string();
    if let Some(r) = roam {
        freqs = r
            .frequencies
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        // Första anslutningen går till accesspunkten i ritningen; startskriptet
        // tar sedan bort valet så att datorn kan byta.
        more.push_str(&format!("  bssid={}\n", r.preferred));
    }
    format!(
        "# Nätlabb: trådlös dator.\nctrl_interface={dir}/ctrl\nnetwork={{\n  ssid=\"{}\"\n  scan_freq={freqs}\n{security}{more}}}\n",
        net.ssid
    )
}

/// Kanalens frekvens i MHz.
pub fn frequency(channel: u8) -> u32 {
    let c = u32::from(channel);
    if c > 14 { 5000 + 5 * c } else { 2407 + 5 * c }
}

/// Det första kommandot i en plan med trådlöst: kontrollerar att allt finns och
/// laddar modulen utan radiokort om den inte redan finns. Misslyckas det har
/// ingenting byggts.
pub fn preflight_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: kontrollerar att det trådlösa går att bygga.
for p in iw hostapd wpa_supplicant; do
    if ! command -v "$p" >/dev/null 2>&1; then
        echo "Nätlabb: $p är inte installerat (paketen iw, hostapd och wpasupplicant)" >&2
        exit 1
    fi
done
[ -d /sys/module/mac80211_hwsim ] && exit 0
if ! modprobe mac80211_hwsim radios=0; then
    echo "Nätlabb: kärnan saknar modulen mac80211_hwsim, så trådlöst nät går inte att bygga (i Ubuntu finns den i linux-modules-extra)" >&2
    exit 1
fi
"#
}

/// Skriver en konfiguration: `$1` katalogen, `$2` filnamnet, `$3` base64.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver nodens trådlösa konfiguration.
set -e
mkdir -p "$1"
chmod 700 "$1"
umask 077
printf '%s' "$3" | base64 -d > "$1/$2"
chmod 600 "$1/$2"
"#
}

/// Början på skripten som rör ett kort: bara `mac80211_hwsim`-kort.
macro_rules! only_hwsim {
    () => {
        r#"case "$1" in nl-*) ;; *) echo "Nätlabb: $1 är inte Nätlabbs radiokort" >&2; exit 1 ;; esac
driver=$(readlink -f "/sys/class/ieee80211/$1/device/driver")
if [ "${driver##*/}" != mac80211_hwsim ]; then
    echo "Nätlabb: $1 är inget simulerat radiokort, rör det inte" >&2
    exit 1
fi
"#
    };
}

/// Flyttar kortet `$1` till namnrymden `$2`.
pub fn move_script() -> &'static str {
    concat!(
        "#!/bin/sh\n# Nätlabb: flyttar ett simulerat radiokort.\nset -e\n",
        only_hwsim!(),
        "iw phy \"$1\" set netns name \"$2\"\n"
    )
}

/// Skapar gränssnittet `$2` på kortet `$1`.
///
/// Fragmenteringsgränsen är den högsta och delar aldrig en ram (MTU är 1500),
/// men den stänger av kärnans snabba sändväg (`ieee80211_check_fast_xmit`). I
/// Linux 7.3 krypterar `mac80211_hwsim` ramarna själv, och den snabba vägen
/// lämnar inte plats för krypteringen: allt som kommer via en brygga eller
/// routas in till det trådlösa nätet kastas då.
pub fn iface_script() -> &'static str {
    concat!(
        "#!/bin/sh\n# Nätlabb: skapar ett trådlöst gränssnitt.\nset -e\n",
        only_hwsim!(),
        "iw phy \"$1\" set frag 2346\n",
        "iw phy \"$1\" interface add \"$2\" type managed\n"
    )
}

/// Startar `hostapd` (i accesspunktens namnrymd): `$1` är katalogen.
pub fn ap_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar accesspunkten.
d="$1"
rm -f "$d/pid"
: > "$d/log"
if ! hostapd -B -P "$d/pid" -f "$d/log" "$d/hostapd.conf" >>"$d/log" 2>&1; then
    echo "Nätlabb: hostapd startade inte" >&2
    tail -n 20 "$d/log" >&2
    exit 1
fi
"#
}

/// Startar `wpa_supplicant` (i datorns namnrymd): `$1` katalogen, `$2`
/// gränssnittet.
pub fn sta_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: kopplar upp en trådlös dator.
d="$1"
rm -f "$d/pid"
: > "$d/log"
if ! wpa_supplicant -B -D nl80211 -i "$2" -c "$d/wpa.conf" -P "$d/pid" -f "$d/log" >>"$d/log" 2>&1; then
    echo "Nätlabb: wpa_supplicant startade inte" >&2
    tail -n 20 "$d/log" >&2
    exit 1
fi
"#
}

/// Stoppar nodens `hostapd` eller `wpa_supplicant`.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar nodens trådlösa program.
f="$1/pid"
[ -s "$f" ] || exit 0
pid=$(cat "$f")
pkill -F "$f" 'hostapd|wpa_supplicant' || exit 0
i=0
# En zombie har tom kommandorad.
while [ -n "$(tr -d '\0' < "/proc/$pid/cmdline" 2>/dev/null)" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        pkill -9 -F "$f" 'hostapd|wpa_supplicant'
        break
    fi
    sleep 0.1
done
exit 0
"#
}

/// Läser läget (i nodens namnrymd): `$1` katalogen, `$2` gränssnittet, `$3`
/// `ap` eller `sta`.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser läget i det trådlösa nätet.
d="$1"
if [ -s "$d/pid" ] && pkill -0 -F "$d/pid" 2>/dev/null; then echo kör; else echo stoppad; fi
if [ "$3" = ap ]; then
    iw dev "$2" station dump 2>/dev/null || true
    # Användare med eget VLAN sitter på ett eget gränssnitt.
    for v in /sys/class/net/"$2".*; do
        [ -e "$v" ] && iw dev "${v##*/}" station dump 2>/dev/null
    done
    # Vem som är inloggad (bara Enterprise-nät har användare).
    hostapd_cli -p "$d/ctrl" -i "$2" all_sta 2>/dev/null |
        sed -n 's/^\([0-9a-f:]\{17\}\)$/sta \1/p;s/^dot1xAuthSessionUserName=/user /p;s/^vlan_id=/vlan /p'
else
    iw dev "$2" link 2>/dev/null || true
    # Radion är kopplad redan innan inloggningen är klar.
    iw dev "$2" station dump 2>/dev/null | grep 'authorized:'
fi
echo "--- logg ---"
tail -n 300 "$d/log" 2>/dev/null || true
"#
}

fn script_argv(script: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["sh", "-c", script, name].map(String::from).to_vec();
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

pub fn preflight_argv() -> Vec<String> {
    script_argv(preflight_script(), PREFLIGHT_NAME, &[])
}

/// argv som skapar (`add`) eller tar bort (`del`) kortet för `node`.
pub fn radio_argv(action: &str, node: &str) -> Vec<String> {
    vec![crate::rstpd::exe(), COMMAND.into(), action.into(), phy_name(node)]
}

/// Argumenten efter `wifi-radio` som `allow` godkänner.
pub fn args_ok(args: &[String]) -> bool {
    matches!(args, [a, phy] if (a == "add" || a == "del") && phy_ok(phy))
}

pub fn move_argv(node: &str, ns: &str) -> Vec<String> {
    script_argv(move_script(), MOVE_NAME, &[&phy_name(node), ns])
}

pub fn iface_argv(node: &str, iface: &str) -> Vec<String> {
    script_argv(iface_script(), IFACE_NAME, &[&phy_name(node), iface])
}

pub fn ap_setup_argv(n: &Node, c: &ApConfig, dynamic: bool) -> Vec<String> {
    script_argv(
        setup_script(),
        SETUP_NAME,
        &[
            &node_dir(&n.name),
            "hostapd.conf",
            &base64(&hostapd_conf(n, c, dynamic)),
        ],
    )
}

/// Skriver VLAN-filen för ett Enterprise-nät (`vlan0` till `vlan3`).
pub fn vlan_setup_argv(n: &Node, c: &ApConfig, index: usize, vlans: &[u16]) -> Vec<String> {
    script_argv(
        setup_script(),
        SETUP_NAME,
        &[
            &node_dir(&n.name),
            &format!("vlan{index}"),
            &base64(&crate::wifi_enterprise::vlan_file(c, index, vlans)),
        ],
    )
}

pub fn sta_setup_argv(
    node: &str,
    c: &ApConfig,
    login: &WifiLogin,
    roam: Option<&crate::wifi_roam::Roaming>,
) -> Vec<String> {
    script_argv(
        setup_script(),
        SETUP_NAME,
        &[
            &node_dir(node),
            "wpa.conf",
            &base64(&supplicant_conf(node, c, login, roam)),
        ],
    )
}

pub fn ap_start_argv(node: &str) -> Vec<String> {
    script_argv(ap_script(), AP_NAME, &[&node_dir(node)])
}

pub fn sta_start_argv(node: &str, iface: &str) -> Vec<String> {
    script_argv(sta_script(), STA_NAME, &[&node_dir(node), iface])
}

pub fn stop_argv(node: &str) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, &[&node_dir(node)])
}

/// argv som läser läget i nodens namnrymd.
pub fn show_argv(node: &str, iface: &str, ap: bool) -> Vec<String> {
    let mut a: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
    let role = if ap { "ap" } else { "sta" };
    a.extend(script_argv(
        show_script(),
        SHOW_NAME,
        &[&node_dir(node), iface, role],
    ));
    a
}

/// Raden för förhandsgranskningen.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == ap_script() => {
            Some(format!("startar accesspunkten på {ns}"))
        }
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..]
            if *script == sta_script() || *script == crate::wifi_roam::start_script() =>
        {
            Some(format!("kopplar upp {ns} trådlöst"))
        }
        _ => None,
    }
}

/// En dator som accesspunkten ser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    pub mac: String,
    /// Inloggad (nyckelutbytet klart, eller öppet nät).
    pub authorized: bool,
    pub signal: Option<i32>,
    /// Användaren i ett Enterprise-nät.
    pub user: Option<String>,
    /// VLAN:et som RADIUS-servern gav användaren.
    pub vlan: Option<u16>,
}

/// Läget för en accesspunkt eller en trådlös dator.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Status {
    pub running: bool,
    /// Accesspunktens anslutna datorer.
    pub clients: Vec<Client>,
    /// Datorns anslutning: SSID, om den är ansluten.
    pub ssid: Option<String>,
    /// Accesspunktens adress (BSSID), om datorn är ansluten.
    pub bssid: Option<String>,
    pub signal: Option<i32>,
    pub log: Vec<String>,
}

fn dbm(s: &str) -> Option<i32> {
    s.split_whitespace().next()?.parse().ok()
}

/// Tolkar [`show_script`]s utskrift.
pub fn parse_status(out: &str) -> Status {
    let mut lines = out.lines();
    let mut s = Status {
        running: lines.next().is_some_and(|l| l.trim() == "kör"),
        ..Status::default()
    };
    let mut connected = false;
    let mut logged_in = true;
    let mut current = None;
    for l in lines.by_ref() {
        if l == "--- logg ---" {
            break;
        }
        if let Some(rest) = l.strip_prefix("Station ") {
            s.clients.push(Client {
                mac: rest.split_whitespace().next().unwrap_or_default().into(),
                authorized: false,
                signal: None,
                user: None,
                vlan: None,
            });
            continue;
        }
        // `hostapd_cli all_sta`, filtrerad av skriptet.
        if let Some(mac) = l.strip_prefix("sta ") {
            current = s.clients.iter().position(|c| c.mac.eq_ignore_ascii_case(mac));
            continue;
        }
        if let Some(c) = current.and_then(|i: usize| s.clients.get_mut(i)) {
            if let Some(user) = l.strip_prefix("user ") {
                // Namnet kommer från datorn: visa bara vanliga tecken.
                c.user = Some(user.chars().filter(|c| !c.is_control()).take(64).collect());
                continue;
            }
            if let Some(vlan) = l.strip_prefix("vlan ") {
                c.vlan = vlan.trim().parse().ok().filter(|v| *v > 0);
                continue;
            }
        }
        if let Some(rest) = l.strip_prefix("Connected to ") {
            connected = true;
            s.bssid = rest.split_whitespace().next().map(String::from);
        }
        let t = l.trim();
        if let Some(v) = t.strip_prefix("SSID: ") {
            s.ssid = Some(v.to_string());
        } else if let Some(v) = t.strip_prefix("signal:") {
            match s.clients.last_mut() {
                Some(c) => c.signal = dbm(v),
                None => s.signal = dbm(v),
            }
        } else if let Some(v) = t.strip_prefix("authorized:") {
            let yes = v.trim() == "yes";
            match s.clients.last_mut() {
                Some(c) => c.authorized = yes,
                None => logged_in = yes,
            }
        }
    }
    // Den som inte har kommit in är varken ansluten eller inloggad.
    if !connected || !logged_in {
        (s.ssid, s.bssid, s.signal) = (None, None, None);
    }
    for c in s.clients.iter_mut().filter(|c| !c.authorized) {
        (c.user, c.vlan) = (None, None);
    }
    s.log = lines.map(String::from).collect();
    s
}

/// Går modulen att använda (laddad, eller `modprobe` hittar den)?
pub fn module_available() -> bool {
    crate::netem::kernel_has("mac80211_hwsim")
}

/// Finns programmen?
pub fn installed() -> bool {
    ["/usr/sbin/iw", "/usr/sbin/hostapd", "/usr/sbin/wpa_supplicant"]
        .iter()
        .all(|p| Path::new(p).is_file())
}

/// Varningarna om det trådlösa. `module` säger om `mac80211_hwsim` finns.
/// Lösenord nämns aldrig. `true` betyder fel (stoppar bygget), annars varning.
pub fn problems(t: &Topology, module: bool, programs: bool) -> Vec<(bool, NodeId, String)> {
    let mut out: Vec<(bool, NodeId, String)> = Vec::new();
    for n in &t.nodes {
        let name = &n.name;
        let Some(c) = &n.ns.ap else { continue };
        if n.kind != NodeKind::Host || !n.creates_netns() {
            out.push((
                false,
                n.id,
                format!("{name}: bara en värd med egen namnrymd kan vara accesspunkt."),
            ));
            continue;
        }
        if !module {
            out.push((false, n.id, format!(
                "Kärnan saknar modulen mac80211_hwsim, så det trådlösa nätet på {name} går inte att bygga (i Ubuntu finns den i linux-modules-extra)."
            )));
        }
        if !programs {
            out.push((false, n.id, format!(
                "iw, hostapd eller wpa_supplicant är inte installerat, så det trådlösa nätet på {name} går inte att bygga. Installera iw, hostapd och wpasupplicant."
            )));
        }
        let mut wrong = |m: &str| out.push((true, n.id, format!("Accesspunkten {name}: {m}")));
        if !CHANNELS.contains(&c.channel) {
            wrong("kanalen ska vara 1-11, 36, 40, 44 eller 48.");
        }
        if c.extra.len() >= MAX_SSIDS {
            wrong("högst fyra nätnamn (SSID).");
        }
        if crate::wifi_roam::duplicate_ssid(c) {
            wrong("två nät har samma SSID.");
        }
        for net in c.nets() {
            if !ssid_ok(net.ssid) {
                wrong("SSID ska vara 1 till 32 byte utan citattecken och bakstreck.");
            }
            if net.security.shared_key() && !password_ok(net.key()) {
                wrong("lösenordet ska vara 8 till 63 vanliga tecken utan citattecken och bakstreck.");
            }
            if net.vlan.is_some_and(|v| !(1..=4094).contains(&v)) {
                wrong("VLAN ska vara 1 till 4094.");
            }
        }
        let cables: Vec<_> = t.links_of(n.id).filter(|l| !l.is_radio()).collect();
        if cables.is_empty() {
            out.push((
                false,
                n.id,
                format!("Accesspunkten {name} har ingen kabel till nätet."),
            ));
        }
        for l in cables {
            if l.ends_for(n.id).is_some_and(|(me, _)| !me.iface.bridged) {
                out.push((false, n.id, format!(
                    "Accesspunkten {name}: en kabel är inte kopplad till bryggan, så det trådlösa nätet når inte den."
                )));
            }
        }
    }
    let mut seen: Vec<NodeId> = Vec::new();
    for l in t.links.iter().filter(|l| l.is_radio()) {
        let (sta, other) = if l.a.iface.wifi.is_some() {
            (&l.a, &l.b)
        } else {
            (&l.b, &l.a)
        };
        let (Some(s), Some(o)) = (t.node(sta.node), t.node(other.node)) else {
            continue;
        };
        let name = &s.name;
        let mut wrong = |m: String| out.push((true, s.id, m));
        if other.iface.wifi.is_some() || o.ns.ap.is_none() {
            wrong(format!(
                "{name}: en trådlös länk måste gå till en accesspunkt, inte till {}.",
                o.name
            ));
            continue;
        }
        if !can_be_station(s) {
            wrong(format!("{name}: bara datorer och routrar kan vara trådlösa."));
        }
        if seen.contains(&s.id) {
            wrong(format!("{name} kan bara ha ett trådlöst gränssnitt."));
        }
        seen.push(s.id);
        if l.bond.is_some() || l.mlag.is_some() {
            wrong(format!(
                "{name}: ett trådlöst gränssnitt kan inte ingå i ett länkaggregat."
            ));
        }
        if l.netem_active().is_some() {
            wrong(format!(
                "{name}: kabelegenskaper går inte att sätta på en trådlös länk."
            ));
        }
        if !sta.iface.vlans.is_empty() || sta.iface.eap.is_some() {
            wrong(format!(
                "{name}: VLAN-undergränssnitt och 802.1X går inte på ett trådlöst gränssnitt."
            ));
        }
        if other.iface.dot1x || other.iface.port_security.is_some() {
            wrong(format!(
                "{name}: 802.1X och port security går inte på en trådlös länk."
            ));
        }
        let login = sta
            .iface
            .wifi
            .as_ref()
            .map(|w| w.password.as_str())
            .unwrap_or_default();
        let shared = o.ns.ap.as_ref().is_some_and(|c| {
            let ssid = sta.iface.wifi.as_ref().map_or("", |w| w.ssid.as_str());
            c.net(ssid).is_none_or(|n| n.security.shared_key())
        });
        if shared && !login.is_empty() && !password_ok(login) {
            wrong(format!(
                "{name}: det trådlösa lösenordet ska vara 8 till 63 vanliga tecken utan citattecken och bakstreck."
            ));
        }
    }
    crate::wifi_roam::problems(t, &mut out);
    crate::wifi_enterprise::problems(t, &mut out);
    out
}

/// Kopplar länken trådlöst (eller tillbaka till kabel). Gör ingenting om ingen
/// ände är en accesspunkt och den andra en dator eller router.
pub fn set_radio(t: &mut Topology, link: crate::model::LinkId, on: bool) -> bool {
    let Some(l) = t.link(link) else { return false };
    let is_ap = |id: NodeId| {
        t.node(id)
            .is_some_and(|n| n.ns.ap.is_some() || n.appliance == Appliance::Accesspunkt)
    };
    let sta_a = is_ap(l.b.node) && t.node(l.a.node).is_some_and(can_be_station);
    let sta_b = is_ap(l.a.node) && t.node(l.b.node).is_some_and(can_be_station);
    if !(sta_a || sta_b) || on == l.is_radio() {
        return false;
    }
    let (sta, ap_node) = if sta_a {
        (l.a.node, l.b.node)
    } else {
        (l.b.node, l.a.node)
    };
    let taken: Vec<String> = t
        .links_of(sta)
        .filter(|x| x.id != link)
        .filter_map(|x| x.ends_for(sta).map(|(me, _)| me.iface.name.clone()))
        .collect();
    let prefix = if on { "wlan" } else { "eth" };
    let name = (0..)
        .map(|i| format!("{prefix}{i}"))
        .find(|c| !taken.contains(c))
        .unwrap_or_default();
    let ap_name = if on {
        format!("wifi{link}")
    } else {
        t.default_ifname(ap_node, sta, link)
    };
    let Some(l) = t.link_mut(link) else { return false };
    if on {
        l.netem = None;
        l.bond = None;
        l.mlag = None;
    }
    for ep in [&mut l.a, &mut l.b] {
        if ep.node == sta {
            ep.iface.name = name.clone();
            ep.iface.wifi = on.then(WifiLogin::default);
            ep.iface.vlans.clear();
            ep.iface.eap = None;
        } else {
            ep.iface.name = ap_name.clone();
            ep.iface.wifi = None;
            ep.iface.bridged = true;
            ep.iface.dot1x = false;
            ep.iface.port_security = None;
        }
    }
    true
}

// ------------------------------------------------------------------ netlink

const HWSIM_CMD_NEW_RADIO: u8 = 4;
const HWSIM_CMD_DEL_RADIO: u8 = 5;
const HWSIM_ATTR_REG_CUSTOM_REG: u16 = 12;
const HWSIM_ATTR_RADIO_NAME: u16 = 17;
const HWSIM_ATTR_NO_VIF: u16 = 18;
const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const NLMSG_ERROR: u16 = 2;

/// Ett generiskt netlink-meddelande.
fn message(kind: u16, flags: u16, cmd: u8, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = vec![cmd, 1, 0, 0];
    for (t, data) in attrs {
        let len = (4 + data.len()) as u16;
        body.extend(len.to_ne_bytes());
        body.extend(t.to_ne_bytes());
        body.extend_from_slice(data);
        body.resize(body.len().next_multiple_of(4), 0);
    }
    let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
    m.extend(kind.to_ne_bytes());
    m.extend(flags.to_ne_bytes());
    m.extend(1u32.to_ne_bytes());
    m.extend(0u32.to_ne_bytes());
    m.extend(body);
    m
}

/// Attributet `want` i ett generiskt netlink-svar.
fn attribute(reply: &[u8], want: u16) -> Option<&[u8]> {
    let mut at = 20; // nlmsghdr och genlmsghdr
    while at + 4 <= reply.len() {
        let len = u16::from_ne_bytes(reply[at..at + 2].try_into().ok()?) as usize;
        let t = u16::from_ne_bytes(reply[at + 2..at + 4].try_into().ok()?) & 0x3fff;
        if len < 4 || at + len > reply.len() {
            return None;
        }
        if t == want {
            return Some(&reply[at + 4..at + len]);
        }
        at += len.next_multiple_of(4);
    }
    None
}

/// Felnumret i ett `NLMSG_ERROR` (0 eller positivt är lyckat).
fn error_code(reply: &[u8]) -> Option<i32> {
    let kind = u16::from_ne_bytes(reply.get(4..6)?.try_into().ok()?);
    (kind == NLMSG_ERROR).then(|| reply.get(16..20)?.try_into().ok().map(i32::from_ne_bytes))?
}

struct Netlink(std::os::fd::OwnedFd);

impl Netlink {
    fn open() -> std::io::Result<Netlink> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // SAFETY: vanliga anrop; filbeskrivaren ägs direkt.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let time = libc::timeval {
            tv_sec: 10,
            tv_usec: 0,
        };
        // SAFETY: pekaren och längden hör ihop.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const time).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(Netlink(fd))
    }

    /// Skickar till kärnan och läser det första svaret.
    fn talk(&self, m: &[u8]) -> std::io::Result<Vec<u8>> {
        use std::os::fd::AsRawFd;
        // SAFETY: bufferten och längden hör ihop; utan adress går det till kärnan.
        let sent = unsafe { libc::send(self.0.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) };
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = vec![0u8; 8192];
        // SAFETY: bufferten och längden hör ihop.
        let n = unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(buf)
    }
}

/// Skapar eller tar bort radiokortet `phy` i den här namnrymden.
fn radio(action: &str, phy: &str) -> Result<(), String> {
    // Aldrig i datorns egen namnrymd.
    let own = std::fs::read_link("/proc/self/ns/net").map_err(|e| e.to_string())?;
    let host = std::fs::read_link("/proc/1/ns/net").map_err(|e| e.to_string())?;
    if own == host {
        return Err("radiokort skapas bara i en nods egen namnrymd".into());
    }
    let io = |e: std::io::Error| format!("netlink: {e}");
    let nl = Netlink::open().map_err(io)?;
    let reply = nl
        .talk(&message(
            GENL_ID_CTRL,
            1,
            CTRL_CMD_GETFAMILY,
            &[(CTRL_ATTR_FAMILY_NAME, b"MAC80211_HWSIM\0")],
        ))
        .map_err(io)?;
    let family = attribute(&reply, CTRL_ATTR_FAMILY_ID)
        .and_then(|a| a.try_into().ok().map(u16::from_ne_bytes))
        .filter(|_| error_code(&reply).is_none())
        .ok_or("modulen mac80211_hwsim är inte laddad")?;
    let name = (HWSIM_ATTR_RADIO_NAME, phy.as_bytes());
    // Den egna regeldomänen 0 i mac80211_hwsim tillåter kanalerna 1-11 och
    // 36-48 utan att datorns egen regeldomän rörs.
    let regd = 0u32.to_ne_bytes();
    let attrs: Vec<(u16, &[u8])> = if action == "add" {
        vec![name, (HWSIM_ATTR_REG_CUSTOM_REG, &regd), (HWSIM_ATTR_NO_VIF, &[])]
    } else {
        vec![name]
    };
    let cmd = if action == "add" {
        HWSIM_CMD_NEW_RADIO
    } else {
        HWSIM_CMD_DEL_RADIO
    };
    // NLM_F_REQUEST | NLM_F_ACK
    let reply = nl.talk(&message(family, 5, cmd, &attrs)).map_err(io)?;
    match error_code(&reply) {
        Some(code) if code >= 0 => Ok(()),
        Some(code) => Err(std::io::Error::from_raw_os_error(-code).to_string()),
        None => Err("oväntat svar från kärnan".into()),
    }
}

/// `natlabb wifi-radio add|del NAMN`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(args_ok(args), "användning: natlabb {COMMAND} add|del nl-NAMN");
    radio(&args[0], &args[1]).map_err(|e| anyhow::anyhow!("radiokortet {}: {e}", args[1]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{self, Plan, PlanOptions};
    use crate::validate::{Severity, validate};

    fn lab() -> Topology {
        (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "tradlost")
            .unwrap()
            .build)()
    }

    fn id(t: &Topology, name: &str) -> NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    fn lines(p: &Plan) -> Vec<String> {
        p.cmds().map(|c| c.argv.join(" ")).collect()
    }

    fn allowed(p: &Plan) {
        for c in p.cmds() {
            let text = c.argv.join(" ");
            if text.contains("natlabb-wifi") || text.contains(COMMAND) {
                assert_eq!(crate::allow::check(&c.argv), Ok(()), "{text}");
            }
        }
    }

    #[test]
    fn en_dator_till_en_accesspunkt_blir_tradlos() {
        let t = lab();
        let ap = id(&t, "ap1");
        let s = stations(&t, ap);
        assert_eq!(s.len(), 2);
        assert!(s.iter().all(|s| s.iface == "wlan0"));
        for l in t.links.iter().filter(|l| l.is_radio()) {
            let (me, peer) = l.ends_for(ap).unwrap();
            assert!(me.iface.bridged);
            assert!(t.placement(me, peer).is_none());
            assert!(t.placement(peer, me).is_some());
        }
        let back = Topology::from_json(&t.to_json().unwrap()).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn kabel_och_tradlost_gar_att_byta() {
        let mut t = lab();
        let link = t.links.iter().find(|l| l.is_radio()).unwrap().id;
        assert!(set_radio(&mut t, link, false));
        assert!(!t.link(link).unwrap().is_radio());
        assert!(set_radio(&mut t, link, true));
        assert_eq!(stations(&t, id(&t, "ap1")).len(), 2);
        // En kabel mellan två switchar kan aldrig bli trådlös.
        let cable = t.links[0].id;
        assert!(!set_radio(&mut t, cable, true));
    }

    #[test]
    fn planen_skapar_korten_i_accesspunktens_namnrymd_och_allt_tillats() {
        let t = lab();
        let build = plan::build_plan(&t, &PlanOptions::default());
        allowed(&build);
        allowed(&plan::teardown_plan(&t));
        let l = lines(&build);
        assert!(l[0].contains(PREFLIGHT_NAME), "{}", l[0]);
        let radios: Vec<_> = l.iter().filter(|x| x.contains("wifi-radio add")).collect();
        assert_eq!(radios.len(), 3, "{radios:?}");
        assert!(radios.iter().all(|x| x.starts_with("ip netns exec ap1 ")));
        // Ingen kabel byggs till de trådlösa datorerna.
        assert!(!l.iter().any(|x| x.contains("type veth") && x.contains("wlan")));
        for c in build.cmds() {
            assert!(!c.argv.join(" ").contains(DEFAULT_PASSWORD));
        }
        let down = lines(&plan::teardown_plan(&t));
        assert_eq!(down.iter().filter(|x| x.contains("wifi-radio del")).count(), 3);
    }

    #[test]
    fn andrat_losenord_bygger_bara_om_det_tradlosa_och_vlan_far_en_egen_brygga() {
        let old = lab();
        let mut new = old.clone();
        let ap = id(&new, "ap1");
        let c = new.node_mut(ap).unwrap().ns.ap.as_mut().unwrap();
        c.password = "ett annat losen".into();
        c.security = Security::Wpa3;
        c.vlan = Some(20);
        let diff = plan::diff_plan(&old, &new, &PlanOptions::default());
        allowed(&diff);
        let l = lines(&diff);
        assert!(l.iter().any(|x| x.contains("wifi-radio add")));
        assert!(!l.iter().any(|x| x.contains("ip netns del")), "{l:?}");
        assert!(l.iter().any(|x| x.contains("type vlan id 20")), "{l:?}");
        let conf = hostapd_conf(
            new.node(ap).unwrap(),
            new.node(ap).unwrap().ns.ap.as_ref().unwrap(),
            false,
        );
        assert!(conf.contains("wpa_key_mgmt=SAE") && conf.contains("ieee80211w=2"));
        assert!(conf.contains("bridge=wlanbr"));
        // Utan ändring händer ingenting med det trådlösa.
        let same = lines(&plan::diff_plan(&old, &old, &PlanOptions::default()));
        assert!(!same.iter().any(|x| x.contains("wifi")), "{same:?}");
    }

    #[test]
    fn andra_argument_och_skript_nekas() {
        let exe = crate::rstpd::exe();
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let deny = |a: Vec<String>| assert!(crate::allow::check(&a).is_err(), "{a:?}");
        // Radiokort aldrig på datorn, och bara nl-namn.
        deny(v(&[&exe, "wifi-radio", "add", "nl-pc1"]));
        for bad in [["add", "phy0"], ["add", "nl-a;id"], ["list", "nl-pc1"]] {
            deny(v(&[
                "ip",
                "netns",
                "exec",
                "ap1",
                &exe,
                "wifi-radio",
                bad[0],
                bad[1],
            ]));
        }
        let mv = move_argv("pc1", "pc1");
        deny(mv.clone());
        let mut other = v(&["ip", "netns", "exec", "ap1"]);
        other.extend(mv);
        assert_eq!(crate::allow::check(&other), Ok(()));
        *other.iter_mut().rfind(|a| *a == "nl-pc1").unwrap() = "phy0".into();
        deny(other);
        let mut setup = sta_setup_argv("pc1", &ApConfig::default(), &WifiLogin::default(), None);
        setup[4] = "/etc/wpa_supplicant".into();
        deny(setup);
        assert!(!args_ok(&v(&["add", "nl-"])));
    }

    #[test]
    fn varningar_och_fel_utan_losenord() {
        let mut t = lab();
        assert!(problems(&t, true, true).is_empty());
        let no_module = problems(&t, false, true);
        assert!(no_module.iter().any(|p| !p.0 && p.2.contains("mac80211_hwsim")));
        let ap = id(&t, "ap1");
        t.node_mut(ap).unwrap().ns.ap.as_mut().unwrap().password = "kort".into();
        let l = t.links.iter().position(|l| l.is_radio()).unwrap();
        t.links[l].netem = Some(crate::netem::Netem {
            delay_ms: 10,
            ..Default::default()
        });
        let found = validate(&t);
        let errors: Vec<_> = found.iter().filter(|p| p.severity == Severity::Error).collect();
        assert!(errors.len() >= 2, "{errors:?}");
        assert!(!errors.iter().any(|p| p.message.contains("kort\"")));
    }

    #[test]
    fn laget_tolkas() {
        let ap = parse_status(
            "kör\nStation 02:00:00:00:01:00 (on wlan0)\n\tsignal:  \t-30 dBm\n\tauthorized:\tyes\n--- logg ---\nrad\n",
        );
        assert!(ap.running && ap.clients[0].authorized);
        assert_eq!(ap.clients[0].signal, Some(-30));
        assert_eq!(ap.log, ["rad"]);
        let sta = parse_status(
            "kör\nConnected to 02:00:00:00:00:00 (on wlan0)\n\tSSID: natlabb\n\tsignal: -30 dBm\n--- logg ---\n",
        );
        assert_eq!((sta.ssid.as_deref(), sta.signal), (Some("natlabb"), Some(-30)));
        assert_eq!(parse_status("stoppad\nNot connected.\n").ssid, None);
        // Kopplad till accesspunkten men inte inloggad.
        let link = "kör\nConnected to 02:00:00:00:00:00 (on wlan0)\n\tSSID: natlabb\n\tsignal: -30 dBm\n";
        let waiting = parse_status(&format!("{link}\tauthorized:\tno\n--- logg ---\n"));
        assert_eq!((waiting.ssid, waiting.bssid, waiting.signal), (None, None, None));
        let done = parse_status(&format!("{link}\tauthorized:\tyes\n--- logg ---\n"));
        assert_eq!(done.ssid.as_deref(), Some("natlabb"));
    }
}
