//! Flera nätnamn per accesspunkt och roaming mellan accesspunkter.
//!
//! Accesspunkter med samma [`ApConfig::group`] bildar en **roaminggrupp**. Alla
//! radiokort i gruppen skapas i den första accesspunktens namnrymd (se
//! [`crate::wifi`]), så att en dator hör hela gruppen och inget annat. Datorn
//! kopplas i ritningen till en av accesspunkterna; den får den första
//! anslutningen, och sedan kan datorn byta till en annan med samma SSID.
//! Bytet styrs med `wpa_cli roam` ([`roam_script`]), och `wpa_supplicant` byter
//! själv när accesspunkten försvinner. Signalstyrkan i `mac80211_hwsim` är
//! densamma för alla datorer, så läget på ritytan styr den inte.

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::model::{Node, NodeId, Topology, VlanMode};
use crate::wifi::{self, ApConfig, Net, Security};

pub const START_NAME: &str = "natlabb-wifi-sta-roam";
pub const ROAM_NAME: &str = "natlabb-wifi-roam";

/// Accesspunktens gränssnitt för nät nummer `index`.
pub fn bss_iface(index: usize) -> String {
    if index == 0 {
        wifi::AP_IFACE.into()
    } else {
        format!("{}_{index}", wifi::AP_IFACE)
    }
}

/// Har två av accesspunktens nät samma namn?
pub fn duplicate_ssid(c: &ApConfig) -> bool {
    let nets = c.nets();
    nets.iter()
        .any(|a| nets.iter().filter(|b| b.ssid == a.ssid).count() > 1)
}

/// Får accesspunkten egna, förutsägbara BSSID? En accesspunkt med ett nät och
/// utan grupp behåller radiokortets adress.
pub fn fixed_bssid(c: &ApConfig) -> bool {
    !c.extra.is_empty() || !c.group().is_empty()
}

/// Accesspunktens adress för nät nummer `index`, lokalt administrerad och
/// räknad ur nodens namn.
pub fn bssid(node: &str, index: usize) -> String {
    // FNV-1a: samma namn ger samma adress mellan körningar.
    let h = node.bytes().fold(0x811c_9dc5u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    let [_, a, b, c] = h.to_be_bytes();
    format!("02:4e:{a:02x}:{b:02x}:{c:02x}:{index:02x}")
}

pub fn bssid_ok(s: &str) -> bool {
    s.len() == 17
        && s.starts_with("02:4e:")
        && s.split(':').all(|p| {
            p.len() == 2
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// Accesspunkterna i samma grupp som `ap` (den själv med), i ritningens
/// ordning. Utan grupp bara den själv.
pub fn members(t: &Topology, ap: NodeId) -> Vec<&Node> {
    let Some(me) = t.node(ap).and_then(wifi::ap) else {
        return Vec::new();
    };
    t.nodes
        .iter()
        .filter(|n| {
            wifi::ap(n).is_some_and(|c| n.id == ap || (!me.group().is_empty() && c.group() == me.group()))
        })
        .collect()
}

/// Accesspunkten vars namnrymd gruppens radiokort skapas i.
pub fn leader(t: &Topology, ap: NodeId) -> Option<&Node> {
    members(t, ap).first().copied()
}

/// En accesspunkt som en dator kan vara ansluten till.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub ap: NodeId,
    pub name: String,
    pub bssid: String,
    pub channel: u8,
}

/// Accesspunkterna i `ap`s grupp som sänder `ssid` (tomt = `ap`s första nät).
pub fn targets(t: &Topology, ap: NodeId, ssid: &str) -> Vec<Target> {
    let Some(ssid) = t
        .node(ap)
        .and_then(wifi::ap)
        .and_then(|c| c.net(ssid))
        .map(|n| n.ssid)
    else {
        return Vec::new();
    };
    members(t, ap)
        .into_iter()
        .filter_map(|n| {
            let c = wifi::ap(n)?;
            let net = c.net(ssid)?;
            Some(Target {
                ap: n.id,
                name: n.name.clone(),
                bssid: bssid(&n.name, net.index),
                channel: c.channel,
            })
        })
        .collect()
}

/// Det en dator behöver veta för att kunna byta accesspunkt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roaming {
    /// BSSID för accesspunkten datorn är kopplad till i ritningen.
    pub preferred: String,
    /// Frekvenserna i gruppen som sänder datorns SSID.
    pub frequencies: Vec<u32>,
    /// Snabb övergång (802.11r).
    pub fast: bool,
}

/// Roaming för en dator kopplad till `ap` med nätet `ssid`. `None` när gruppen
/// bara har en accesspunkt som sänder det.
pub fn roaming(t: &Topology, ap: NodeId, ssid: &str) -> Option<Roaming> {
    let all = targets(t, ap, ssid);
    if all.len() < 2 {
        return None;
    }
    let c = t.node(ap).and_then(wifi::ap)?;
    let preferred = all.iter().find(|x| x.ap == ap)?.bssid.clone();
    let mut frequencies: Vec<u32> = all.iter().map(|x| wifi::frequency(x.channel)).collect();
    frequencies.sort_unstable();
    frequencies.dedup();
    Some(Roaming {
        preferred,
        frequencies,
        fast: c.fast && c.net(ssid)?.security.shared_key(),
    })
}

/// Raderna i `hostapd.conf` för snabb övergång (802.11r). Nyckeln som
/// accesspunkterna delar räknas ur gruppen och nätets lösenord.
pub fn ft_conf(n: &Node, c: &ApConfig, net: &Net<'_>) -> String {
    let hash = |label: &str| -> String {
        let text = format!("{label}\n{}\n{}\n{}", c.group(), net.ssid, net.key());
        ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let key = hash("natlabb-ft");
    // nas_identifier är högst 48 byte.
    let name: String = n.name.chars().take(32).collect();
    let domain = ring::digest::digest(&ring::digest::SHA256, c.group().as_bytes());
    let domain = domain.as_ref();
    let mut out = format!(
        "nas_identifier={name}-{}\nr1_key_holder={}\nmobility_domain={:02x}{:02x}\nft_over_ds=0\n\
         reassociation_deadline=20000\npmk_r1_push=1\n",
        net.index,
        bssid(&n.name, net.index).replace(':', ""),
        domain[0],
        domain[1]
    );
    if net.security == Security::Wpa2 {
        out.push_str("ft_psk_generate_local=1\n");
    }
    out.push_str(&format!(
        "r0kh=ff:ff:ff:ff:ff:ff * {key}\nr1kh=00:00:00:00:00:00 00:00:00:00:00:00 {key}\n"
    ));
    out
}

/// Startar `wpa_supplicant` för en dator som kan byta accesspunkt: `$1`
/// katalogen, `$2` gränssnittet. När den första anslutningen är klar tas valet
/// av accesspunkt bort. Loggen får tidsstämplar, så att bytena kan mätas.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: kopplar upp en trådlös dator som kan byta accesspunkt.
d="$1"
rm -f "$d/pid"
: > "$d/log"
if ! wpa_supplicant -B -t -D nl80211 -i "$2" -c "$d/wpa.conf" -P "$d/pid" -f "$d/log" >>"$d/log" 2>&1; then
    echo "Nätlabb: wpa_supplicant startade inte" >&2
    tail -n 20 "$d/log" >&2
    exit 1
fi
i=0
while [ "$i" -lt 100 ]; do
    wpa_cli -p "$d/ctrl" -i "$2" status 2>/dev/null | grep -qx 'wpa_state=COMPLETED' && break
    i=$((i + 1))
    sleep 0.1
done
wpa_cli -p "$d/ctrl" -i "$2" set_network 0 bssid any >/dev/null 2>&1 || true
"#
}

/// Byter accesspunkt (i datorns namnrymd): `$1` katalogen, `$2` gränssnittet,
/// `$3` BSSID. Pingar gatewayen under bytet och skriver ut hur många ping som
/// försvann.
pub fn roam_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: byter accesspunkt och mäter avbrottet.
d="$1"
w() { wpa_cli -p "$d/ctrl" -i "$iface" "$@" 2>/dev/null; }
iface="$2"
if w status | grep -qx "bssid=$3"; then
    echo "redan ansluten"
    exit 0
fi
w scan >/dev/null
sleep 2
i=0
until w bss "$3" | grep -q '^ssid='; do
    i=$((i + 1))
    if [ "$i" -ge 80 ]; then
        echo "Nätlabb: datorn hör inte accesspunkten" >&2
        exit 1
    fi
    sleep 0.1
done
gw=$(ip -4 route show default dev "$iface" | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -n 1)
[ -n "$gw" ] || gw=$(ip -4 neigh show dev "$iface" | sed -n '1s/ .*//p')
p=
if [ -n "$gw" ]; then
    ping -n -i 0.05 -c 80 -W 1 "$gw" >"$d/ping" 2>&1 &
    p=$!
    sleep 0.5
fi
ok=
i=0
while [ "$i" -lt 3 ] && [ -z "$ok" ]; do
    i=$((i + 1))
    w roam "$3" | grep -qx OK || break
    j=0
    while [ "$j" -lt 30 ]; do
        if w status | grep -qx "bssid=$3" && w status | grep -qx 'wpa_state=COMPLETED'; then
            ok=1
            break
        fi
        j=$((j + 1))
        sleep 0.1
    done
done
if [ -n "$p" ]; then
    wait "$p"
    grep 'packets transmitted' "$d/ping"
fi
if [ -z "$ok" ]; then
    echo "Nätlabb: datorn bytte inte accesspunkt" >&2
    exit 1
fi
"#
}

fn script_argv(script: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["sh", "-c", script, name].map(String::from).to_vec();
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

pub fn start_argv(node: &str, iface: &str) -> Vec<String> {
    script_argv(start_script(), START_NAME, &[&wifi::node_dir(node), iface])
}

/// argv som flyttar datorn `node` till accesspunkten med `bssid`.
pub fn roam_argv(node: &str, iface: &str, bssid: &str) -> Vec<String> {
    let mut a: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
    a.extend(script_argv(
        roam_script(),
        ROAM_NAME,
        &[&wifi::node_dir(node), iface, bssid],
    ));
    a
}

/// Ping under ett byte: skickade och besvarade.
pub fn parse_ping(out: &str) -> Option<(u32, u32)> {
    let line = out.lines().find(|l| l.contains("packets transmitted"))?;
    let mut words = line.split_whitespace();
    let sent = words.next()?.parse().ok()?;
    let received = line.split(", ").nth(1)?.split_whitespace().next()?.parse().ok()?;
    Some((sent, received))
}

/// Ett byte av accesspunkt i datorns logg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    pub from: String,
    pub to: String,
    /// Tiden utan anslutning, i millisekunder.
    pub ms: u64,
}

/// Bytena i en `wpa_supplicant`-logg med tidsstämplar (`-t`).
pub fn parse_moves(log: &[String]) -> Vec<Move> {
    let mut out = Vec::new();
    let mut at: Option<String> = None;
    let mut left: Option<f64> = None;
    for line in log {
        let Some((time, rest)) = line.split_once(": ") else {
            continue;
        };
        let Ok(time) = time.parse::<f64>() else { continue };
        if rest.contains("CTRL-EVENT-DISCONNECTED") || rest.contains("Trying to authenticate with") {
            if at.is_some() {
                left.get_or_insert(time);
            }
        } else if let Some((_, c)) = rest.split_once("CTRL-EVENT-CONNECTED - Connection to ") {
            let to = c.split_whitespace().next().unwrap_or_default().to_string();
            if let (Some(from), Some(start)) = (&at, left)
                && *from != to
            {
                out.push(Move {
                    from: from.clone(),
                    to: to.clone(),
                    ms: ((time - start).max(0.0) * 1000.0).round() as u64,
                });
            }
            at = Some(to);
            left = None;
        }
    }
    out
}

/// Accesspunktens nodnamn och SSID för ett BSSID.
pub fn owner(t: &Topology, mac: &str) -> Option<(String, String)> {
    t.nodes
        .iter()
        .filter_map(|n| Some((n, wifi::ap(n)?)))
        .find_map(|(n, c)| {
            c.nets()
                .into_iter()
                .find(|x| bssid(&n.name, x.index).eq_ignore_ascii_case(mac))
                .map(|x| (n.name.clone(), x.ssid.to_string()))
        })
}

/// "PC1 bytte från AP1 till AP2 på 45 ms" för varje byte i loggen.
pub fn move_lines(t: &Topology, station: &str, log: &[String]) -> Vec<String> {
    let name = |mac: &str| owner(t, mac).map_or_else(|| mac.to_string(), |o| o.0);
    parse_moves(log)
        .into_iter()
        .map(|m| {
            format!(
                "{station} bytte från {} till {} på {} ms",
                name(&m.from),
                name(&m.to),
                m.ms
            )
        })
        .collect()
}

/// Ritningen med varje trådlös dator kopplad till den accesspunkt den är
/// ansluten till (`at`: datorns namn till accesspunktens namn).
pub fn associated<'a>(t: &'a Topology, at: &BTreeMap<String, String>) -> Cow<'a, Topology> {
    let mut moves: Vec<(u32, NodeId, NodeId)> = Vec::new();
    for l in t.links.iter().filter(|l| l.is_radio()) {
        let (sta, other) = if l.a.iface.wifi.is_some() {
            (&l.a, &l.b)
        } else {
            (&l.b, &l.a)
        };
        let Some(name) = t.node(sta.node).and_then(|n| at.get(&n.name)) else {
            continue;
        };
        let new = t.nodes.iter().find(|n| n.name == *name && wifi::ap(n).is_some());
        if let Some(new) = new.filter(|n| n.id != other.node) {
            moves.push((l.id, other.node, new.id));
        }
    }
    if moves.is_empty() {
        return Cow::Borrowed(t);
    }
    let mut out = t.clone();
    for (id, old, new) in moves {
        if let Some(l) = out.link_mut(id) {
            for ep in [&mut l.a, &mut l.b] {
                if ep.node == old {
                    ep.node = new;
                }
            }
        }
    }
    Cow::Owned(out)
}

/// Läser vilken accesspunkt varje trådlös dator som kan byta är ansluten till.
pub fn read_associations(t: &Topology, run: &crate::inspect::Runner) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for ap in t.nodes.iter().filter(|n| wifi::ap(n).is_some()) {
        for s in wifi::stations(t, ap.id) {
            if !t.is_here(s.node.id) || roaming(t, ap.id, &s.login.ssid).is_none() {
                continue;
            }
            let Ok(text) = run(&wifi::show_argv(&s.node.name, s.iface, false)) else {
                continue;
            };
            if let Some((name, _)) = wifi::parse_status(&text).bssid.and_then(|b| owner(t, &b)) {
                out.insert(s.node.name.clone(), name);
            }
        }
    }
    out
}

/// Ögonblicksbildens rader för en trådlös dator.
pub fn snapshot_lines(
    t: &Topology,
    node: NodeId,
    run: &crate::inspect::Runner,
) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let Some((ap, iface)) = station_of(t, node) else {
        return out;
    };
    let Some(n) = t.node(node) else { return out };
    let Ok(text) = run(&wifi::show_argv(&n.name, iface, false)) else {
        return out;
    };
    let s = wifi::parse_status(&text);
    if let Some(ssid) = &s.ssid {
        // Vilken accesspunkt det är går bara att se när den kan bytas.
        let at = s
            .bssid
            .and_then(|b| owner(t, &b))
            .map(|o| o.0)
            .or_else(|| t.node(ap).map(|a| a.name.clone()))
            .unwrap_or_default();
        out.insert(format!("ansluten till {at} ({ssid})"));
    }
    out
}

/// Accesspunkten och gränssnittet för datorn `node` i ritningen.
pub fn station_of(t: &Topology, node: NodeId) -> Option<(NodeId, &str)> {
    t.nodes.iter().filter(|a| wifi::ap(a).is_some()).find_map(|a| {
        wifi::stations(t, a.id)
            .into_iter()
            .find(|s| s.node.id == node)
            .map(|s| (a.id, s.iface))
    })
}

/// VLAN:et som en trådlös länk hamnar i vid accesspunkten `ap`.
pub fn link_vlan(t: &Topology, ap: NodeId, link: &crate::model::Link) -> VlanMode {
    let ssid = link
        .ends_for(ap)
        .and_then(|(_, peer)| peer.iface.wifi.as_ref())
        .map_or("", |w| w.ssid.as_str());
    let user_vlan = link.ends_for(ap).and_then(|(_, peer)| {
        let c = t.node(ap).and_then(wifi::ap)?;
        let login = peer.iface.wifi.as_ref()?;
        c.net(ssid)?.security.enterprise().then_some(())?;
        crate::wifi_enterprise::account_vlan(t, c, login)
    });
    match user_vlan.or_else(|| {
        t.node(ap)
            .and_then(wifi::ap)
            .and_then(|c| c.net(ssid))
            .and_then(|n| n.vlan)
    }) {
        Some(v) => VlanMode::Access(v),
        None => VlanMode::None,
    }
}

/// Varningar och fel om grupper, VLAN och datorernas nät.
pub fn problems(t: &Topology, out: &mut Vec<(bool, NodeId, String)>) {
    let aps: Vec<(&Node, &ApConfig)> = t.nodes.iter().filter_map(|n| Some((n, wifi::ap(n)?))).collect();
    for (i, (n, c)) in aps.iter().enumerate() {
        let name = &n.name;
        let same_group = aps[..i]
            .iter()
            .filter(|(_, o)| !c.group().is_empty() && o.group() == c.group());
        for (o, oc) in same_group {
            let other = &o.name;
            let group = c.group();
            for net in c.nets() {
                let Some(on) = oc.net(net.ssid) else { continue };
                if on.security != net.security || on.key() != net.key() {
                    out.push((
                        true,
                        n.id,
                        format!(
                            "{other} och {name} i gruppen {group} har olika skydd eller lösenord för {}.",
                            net.ssid
                        ),
                    ));
                }
                if on.vlan != net.vlan {
                    out.push((false, n.id, format!(
                        "{other} och {name} i gruppen {group} har {} i olika VLAN, så datorn byter nät vid roaming.",
                        net.ssid
                    )));
                }
            }
            if oc.fast != c.fast {
                out.push((
                    true,
                    n.id,
                    format!(
                        "{other} och {name} i gruppen {group}: snabb övergång ska vara på i båda eller ingen."
                    ),
                ));
            }
            if oc.channel == c.channel {
                out.push((false, n.id, format!(
                    "{other} och {name} sänder på samma kanal ({}) och stör varandra på riktiga radiovågor.",
                    c.channel
                )));
            }
        }
        // Switchporten i andra änden måste bära nätens VLAN taggade.
        for l in t.links_of(n.id).filter(|l| !l.is_radio()) {
            let Some((_, peer)) = l.ends_for(n.id) else {
                continue;
            };
            let Some(sw) = t.node(peer.node).filter(|s| s.kind.is_switch()) else {
                continue;
            };
            for vid in crate::wifi_enterprise::vlans(t, c) {
                let carried = match &peer.iface.vlan {
                    VlanMode::Trunk(ids) => ids.contains(&vid) && peer.iface.native_vlan != Some(vid),
                    VlanMode::Access(_) => false,
                    VlanMode::None => sw.kind == crate::model::NodeKind::OvsSwitch,
                };
                if !carried {
                    out.push((
                        false,
                        sw.id,
                        format!(
                            "{}: porten {} mot accesspunkten {name} bär inte VLAN {vid} taggat.",
                            sw.name, peer.iface.name
                        ),
                    ));
                }
            }
        }
    }
    for l in t.links.iter().filter(|l| l.is_radio()) {
        let (sta, other) = if l.a.iface.wifi.is_some() {
            (&l.a, &l.b)
        } else {
            (&l.b, &l.a)
        };
        let (Some(s), Some(c), Some(w)) = (
            t.node(sta.node),
            t.node(other.node).and_then(wifi::ap),
            &sta.iface.wifi,
        ) else {
            continue;
        };
        if c.net(&w.ssid).is_none() {
            out.push((
                true,
                s.id,
                format!("{}: accesspunkten sänder inte nätet {}.", s.name, w.ssid),
            ));
        }
    }
}

#[cfg(test)]
#[path = "wifi_roam_tests.rs"]
mod tests;
