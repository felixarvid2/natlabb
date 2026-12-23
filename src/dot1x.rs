//! 802.1X på portar i en Linuxbrygga, och inloggningen på datorerna.
//!
//! En switchport med `Iface::dot1x` släpper ingen trafik förrän datorn i andra
//! änden har loggat in mot RADIUS-servern (`crate::radius`). Switchen har en
//! managementadress (`SwitchConfig::dot1x`) som den frågar servern från:
//!
//! - Bryggan ligger i datorns namnrymd utan adress. Switchens management får
//!   en egen namnrymd (`nl-1x-<id>`) med ett ben (`mgmt0`) in i bryggan, så
//!   att RADIUS-trafiken går genom labbet och aldrig genom datorns nät.
//! - `hostapd` (drivrutinen `wired`) körs i den namnrymden med ett veth-par
//!   per spärrad port. `tc` flyttar portens EAPOL-ramar (ethertype 0x888e)
//!   till veth-paret och tillbaka, så att bryggan aldrig ser dem.
//! - En nftables-tabell per switch (`bridge natlabb_1x_<id>`) kastar allt annat
//!   till och från porten. En fast vaktslinga i datorns namnrymd frågar
//!   `hostapd` två gånger i sekunden vilka som är godkända och gör mängderna i
//!   tabellen likadana. Posterna har en livstid och förnyas varje varv, så en
//!   port stängs även om `hostapd` eller slingan dör. Inga filer körs från
//!   `/run`, som ofta är monterad `noexec`.
//! - Spärren ligger före port security (priority -350 mot -300), så att en
//!   dator som inte loggat in inte lärs in.
//!
//! Datorn loggar in med `wpa_supplicant` (PEAP med MSCHAPv2). Serverns
//! certifikat kontrolleras inte, eftersom det skapas på nytt i labbet.

use std::net::Ipv4Addr;

use crate::model::{EapLogin, Node, NodeKind, Topology};

/// Mappen (som root) för switcharnas och datorernas filer.
pub const RUN_DIR: &str = "/run/natlabb/dot1x";
/// Prefixet för Nätlabbs nftables-tabeller för 802.1X.
pub const TABLE_PREFIX: &str = "natlabb_1x_";
/// Prefixet för managementnamnrymderna.
pub const NS_PREFIX: &str = "nl-1x-";
/// Prefixet för veth-ändarna i datorns namnrymd.
pub const LINK_PREFIX: &str = "nl1x";

/// `$0` i skripten, så att `allow` känner igen dem.
pub const SWITCH_SETUP_NAME: &str = "natlabb-1x-switch";
pub const HOSTAPD_NAME: &str = "natlabb-1x-hostapd";
pub const WATCH_NAME: &str = "natlabb-1x-watch";
pub const STOP_NAME: &str = "natlabb-1x-stop";
/// Så länge en öppning gäller utan att vaktslingan förnyar den.
pub const LEASE_SECS: u32 = 30;
pub const CLIENT_SETUP_NAME: &str = "natlabb-1x-client";
pub const CLIENT_START_NAME: &str = "natlabb-1x-login";
pub const CLIENT_STOP_NAME: &str = "natlabb-1x-logoff";

/// Finns programmen för switchen och datorerna?
pub fn installed() -> bool {
    [
        "/usr/sbin/hostapd",
        "/usr/sbin/hostapd_cli",
        "/usr/sbin/wpa_supplicant",
        "/usr/sbin/wpa_cli",
    ]
    .iter()
    .all(|p| std::path::Path::new(p).is_file())
}

/// Switchens giltiga 802.1X-inställningar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config<'a> {
    /// Managementadressen och dess prefixlängd.
    pub address: (Ipv4Addr, u8),
    pub server: Ipv4Addr,
    pub secret: &'a str,
    pub vlan: Option<u16>,
}

/// Managementadressen `a.b.c.d/n`.
pub fn address(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let len: u8 = len.parse().ok()?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    (1..=30).contains(&len).then_some((ip, len))
}

/// Inställningarna för en Linuxswitch, om adress och server går att läsa.
pub fn config(n: &Node) -> Option<Config<'_>> {
    if n.kind != NodeKind::Switch {
        return None;
    }
    let c = n.switch.dot1x.as_ref()?;
    Some(Config {
        address: address(&c.address)?,
        server: c.server.trim().parse().ok()?,
        secret: crate::radius::secret_or_default(&c.secret),
        vlan: c.vlan.filter(|v| (1..=4094).contains(v)),
    })
}

/// Portarna (gränssnittsnamnen) med 802.1X på Linuxswitchen `n`.
pub fn ports(t: &Topology, n: &Node) -> Vec<String> {
    if n.kind != NodeKind::Switch {
        return Vec::new();
    }
    let mut out: Vec<String> = t
        .links_of(n.id)
        .filter_map(|l| {
            let (me, peer) = l.ends_for(n.id)?;
            if !me.iface.dot1x {
                return None;
            }
            t.placement(me, peer).map(|p| p.ifname)
        })
        .filter(|i| iface_ok(i))
        .collect();
    out.sort();
    out
}

/// En inloggning på en dator: gränssnittet i nodens namnrymd och uppgifterna.
pub fn logins<'a>(t: &'a Topology, n: &Node) -> Vec<(String, &'a EapLogin)> {
    if !n.creates_netns() {
        return Vec::new();
    }
    let mut out: Vec<(String, &EapLogin)> = t
        .links_of(n.id)
        .filter_map(|l| {
            let (me, peer) = l.ends_for(n.id)?;
            let login = me.iface.eap.as_ref()?;
            if !crate::mail::account_ok(login.identity.trim()) {
                return None;
            }
            t.placement(me, peer).map(|p| (p.ifname, login))
        })
        .filter(|x| iface_ok(&x.0))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Ett gränssnittsnamn som får stå i en filsökväg och ett regelverk.
pub fn iface_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
}

/// Har noden något att bygga för 802.1X?
pub fn involved(t: &Topology, n: &Node) -> bool {
    !ports(t, n).is_empty() || !logins(t, n).is_empty()
}

/// Allt i ritningen som påverkar 802.1X. Ändras det byggs hela 802.1X-delen
/// om, så att alla loggar in på nytt.
pub fn signature(t: &Topology) -> String {
    let mut out = String::new();
    for n in &t.nodes {
        let p = ports(t, n);
        if !p.is_empty() {
            out.push_str(&format!("{} {} {:?} {:?};", n.id, n.name, p, n.switch.dot1x));
        }
        for (i, l) in logins(t, n) {
            out.push_str(&format!("{} {i} {l:?};", n.id));
        }
        for (index, s) in n.ns.services.iter().enumerate() {
            if crate::radius::is_radius(s) {
                out.push_str(&format!("{} {:?};", n.id, crate::radius::files(t, n, index)));
            }
        }
    }
    out
}

/// Managementnamnrymden för switchen.
pub fn ns_name(id: u32) -> String {
    format!("{NS_PREFIX}{id}")
}

/// nftables-tabellen för switchen.
pub fn table_name(id: u32) -> String {
    format!("{TABLE_PREFIX}{id}")
}

/// Katalogen för switchen.
pub fn switch_dir(id: u32) -> String {
    format!("{RUN_DIR}/s{id}")
}

/// Katalogen för datorns inloggningar.
pub fn client_dir(id: u32) -> String {
    format!("{RUN_DIR}/c{id}")
}

/// Är `d` en katalog som [`switch_dir`] (`s`) eller [`client_dir`] (`c`) ger?
pub fn dir_ok(d: &str, kind: char) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_prefix(kind))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Veth-änden i datorns namnrymd för port `i`.
pub fn eap_link(id: u32, i: usize) -> String {
    format!("{LINK_PREFIX}{id}p{i}")
}

/// Managementbenets ände i datorns namnrymd.
pub fn mgmt_link(id: u32) -> String {
    format!("{LINK_PREFIX}{id}m")
}

/// nftables-regelverket som spärrar portarna. Tom utan portar.
pub fn script(id: u32, ports: &[String]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let table = table_name(id);
    let mut pre = String::new();
    let mut fwd = String::new();
    for p in ports {
        pre.push_str(&format!("    iifname \"{p}\" ether type 0x888e accept\n"));
        pre.push_str(&format!(
            "    iifname \"{p}\" iifname . ether saddr != @auth counter drop\n"
        ));
        fwd.push_str(&format!("    oifname \"{p}\" oifname != @open counter drop\n"));
    }
    format!(
        "add table bridge {table}\n\
         delete table bridge {table}\n\
         table bridge {table} {{\n\
         \x20 set auth {{\n\
         \x20   type ifname . ether_addr\n\
         \x20   flags timeout\n\
         \x20 }}\n\
         \x20 set open {{\n\
         \x20   type ifname\n\
         \x20   flags timeout\n\
         \x20 }}\n\
         \x20 chain prerouting {{\n\
         \x20   type filter hook prerouting priority -350; policy accept;\n\
         {pre}\
         \x20 }}\n\
         \x20 chain forward {{\n\
         \x20   type filter hook forward priority -350; policy accept;\n\
         {fwd}\
         \x20 }}\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority -350; policy accept;\n\
         {fwd}\
         \x20 }}\n\
         }}\n"
    )
}

/// Id:t i ett regelverk från [`script`], om texten är exakt ett sådant.
/// `allow` tillåter bara dessa i datorns namnrymd.
pub fn parse_script(text: &str) -> Option<u32> {
    let id: u32 = text
        .lines()
        .next()?
        .strip_prefix("add table bridge ")?
        .strip_prefix(TABLE_PREFIX)?
        .parse()
        .ok()?;
    let ports: Vec<String> = text
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("iifname \"")?
                .strip_suffix("\" ether type 0x888e accept")
                .map(String::from)
        })
        .collect();
    (ports.iter().all(|p| iface_ok(p)) && script(id, &ports) == text).then_some(id)
}

/// `hostapd`-konfigurationen för port `i`.
pub fn hostapd_conf(n: &Node, c: &Config<'_>, i: usize) -> String {
    let d = switch_dir(n.id);
    format!(
        "# Nätlabb: 802.1X på en port.\n\
         interface=eap{i}\n\
         driver=wired\n\
         logger_stdout=-1\n\
         logger_stdout_level=2\n\
         ieee8021x=1\n\
         use_pae_group_addr=1\n\
         eap_reauth_period=0\n\
         ctrl_interface={d}/ctrl\n\
         own_ip_addr={}\n\
         nas_identifier=sw{}\n\
         auth_server_addr={}\n\
         auth_server_port=1812\n\
         auth_server_shared_secret={}\n",
        c.address.0, n.id, c.server, c.secret
    )
}

/// Skriptet som skriver switchens filer: tabellnamnet och för varje port
/// portens namn och `hostapd`-konfigurationen (base64).
pub fn switch_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver filerna för en switch med 802.1X.
set -e
d="$1"
table="$2"
shift 2
mkdir -p "$d/ctrl"
chmod 755 "$d"
i=0
while [ "$#" -ge 2 ]; do
    printf '%s %s\n' "$1" "$table" > "$d/eap$i.port"
    printf '%s' "$2" | base64 -d > "$d/p$i.conf"
    chmod 600 "$d/p$i.conf"
    printf 'spärrad\n' > "$d/eap$i.status"
    : > "$d/eap$i.macs"
    i=$((i + 1))
    shift 2
done
: > "$d/auth.log"
: > "$d/error.log"
: > "$d/hostapd.log"
"#
}

/// argv som skriver switchens filer.
pub fn switch_setup_argv(n: &Node, c: &Config<'_>, ports: &[String]) -> Vec<String> {
    let mut v = script_argv(
        switch_setup_script(),
        SWITCH_SETUP_NAME,
        &[&switch_dir(n.id), &table_name(n.id)],
    );
    for (i, p) in ports.iter().enumerate() {
        v.push(p.clone());
        v.push(crate::services::base64(&hostapd_conf(n, c, i)));
    }
    v
}

/// Startar `hostapd` för alla portar (körs i managementnamnrymden).
pub fn hostapd_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar hostapd för en switchs 802.1X-portar.
set -e
d="$1"
/usr/sbin/hostapd -B -P "$d/hostapd.pid" -f "$d/hostapd.log" "$d"/p*.conf >>"$d/error.log" 2>&1
"#
}

/// Startar vaktslingan (körs i datorns namnrymd, så att den når bryggans
/// nftables-tabell). Slingan frågar `hostapd` vilka stationer som är godkända
/// och öppnar bara för dem. Svarar `hostapd` inte stängs porten. Den kopplas
/// loss med `setsid` och håller inte byggets utdata öppen. Livstiden `30s` i
/// skriptet är [`LEASE_SECS`].
pub fn watch_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: bevakar inloggningarna på en switchs portar.
set -e
d="$1"
for f in "$d"/*.port; do
    i=$(basename "$f" .port)
    n=0
    while [ ! -S "$d/ctrl/$i" ]; do
        n=$((n + 1))
        if [ "$n" -ge 100 ]; then
            echo "Nätlabb: hostapd startade inte för $i" >>"$d/error.log"
            exit 1
        fi
        sleep 0.1
    done
done
: > "$d/watch.pid"
setsid sh -c '
d="$1"
echo $$ > "$d/watch.pid"
mac_ok() {
    case "$1" in
        [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) return 0 ;;
    esac
    return 1
}
cli() {
    timeout 3 /usr/sbin/hostapd_cli -p "$d/ctrl" -s "$d" -i "$i" "$@" 2>/dev/null || true
}
close_all() {
    for f in "$d"/*.port; do
        read -r port table < "$f" || continue
        i=${f##*/}
        i=${i%.port}
        nft "flush set bridge $table auth; flush set bridge $table open" || true
        printf "spärrad\n" > "$d/$i.status"
        : > "$d/$i.macs"
    done
}
trap close_all EXIT
trap "exit 0" TERM INT HUP
seen=0
while :; do
    for f in "$d"/*.port; do
        read -r port table < "$f" || continue
        i=${f##*/}
        i=${i%.port}
        # Godkända stationer, en rad "mac namn". Namnet kommer från datorn.
        new=""
        for mac in $(cli list_sta); do
            mac_ok "$mac" || continue
            reply=$(cli sta "$mac")
            case $(printf "%s\n" "$reply" | sed -n "s/^flags=//p" | head -n 1) in
                *"[AUTHORIZED]"*) ;;
                *) continue ;;
            esac
            user=$(printf "%s\n" "$reply" | sed -n "s/^dot1xAuthSessionUserName=//p" |
                head -n 1 | tr -cd "a-z0-9._-" | cut -c 1-64)
            new="$new$mac $user
"
        done
        old=$(cat "$d/$i.macs" 2>/dev/null || true)
        for mac in $old; do
            case "$new" in
                *"$mac "*) ;;
                *)
                    nft "delete element bridge $table auth { \"$port\" . $mac }" 2>/dev/null || true
                    echo "port $port: utloggad ($mac)" >> "$d/auth.log"
                    ;;
            esac
        done
        macs=""
        status=""
        while read -r mac user; do
            [ -n "$mac" ] || continue
            a="{ \"$port\" . $mac"
            o="{ \"$port\""
            # Ta bort och lägg till i samma transaktion förnyar livstiden.
            if nft "add element bridge $table auth $a }; delete element bridge $table auth $a }; add element bridge $table auth $a timeout 30s }; add element bridge $table open $o }; delete element bridge $table open $o }; add element bridge $table open $o timeout 30s }"; then
                case " $old " in
                    *"$mac"*) ;;
                    *) echo "port $port: godkänd för $user ($mac)" >> "$d/auth.log" ;;
                esac
                macs="$macs$mac "
                status="${status}godkänd: $user ($mac)
"
            fi
        done <<EOF
$new
EOF
        if [ -z "$macs" ]; then
            nft "delete element bridge $table open { \"$port\" }" 2>/dev/null || true
            status="spärrad
"
        fi
        echo "$macs" > "$d/$i.macs"
        if [ "$(cat "$d/$i.status" 2>/dev/null)" != "${status%?}" ]; then
            printf "%s" "$status" > "$d/$i.status"
        fi
    done
    # Nekade inloggningar ur hostapd:s logg (bara till auth.log).
    total=$(wc -l < "$d/hostapd.log")
    if [ "$total" -gt "$seen" ]; then
        sed -n "$((seen + 1)),${total}p" "$d/hostapd.log" |
            sed -n "s/^\(eap[0-9][0-9]*\): CTRL-EVENT-EAP-FAILURE2* \([0-9a-f:]*\).*/\1 \2/p" |
            while read -r i mac; do
                mac_ok "$mac" || continue
                read -r port table < "$d/$i.port" || continue
                echo "port $port: inloggningen nekades ($mac)" >> "$d/auth.log"
            done
        seen=$total
    fi
    sleep 0.5
done
' natlabb-1x-loop "$d" </dev/null >>"$d/error.log" 2>&1 &
i=0
while [ ! -s "$d/watch.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: vaktslingan startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// Stoppar vaktslingan och `hostapd` och stänger portarna, även om slingan
/// redan var död.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar 802.1X på en switch.
d="$1"
stop() {
    [ -s "$1" ] || return 0
    pkill -F "$1" || return 0
    n=0
    while pkill -0 -F "$1" 2>/dev/null && [ "$n" -lt 200 ]; do
        n=$((n + 1))
        sleep 0.05
    done
}
stop "$d/watch.pid"
for f in "$d"/*.port; do
    [ -f "$f" ] || continue
    read -r port table < "$f" || continue
    nft "flush set bridge $table auth; flush set bridge $table open" 2>/dev/null
done
stop "$d/hostapd.pid"
exit 0
"#
}

fn script_argv(script: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut v = vec![
        "sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        name.to_string(),
    ];
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

pub fn hostapd_argv(id: u32) -> Vec<String> {
    script_argv(hostapd_script(), HOSTAPD_NAME, &[&switch_dir(id)])
}

pub fn watch_argv(id: u32) -> Vec<String> {
    script_argv(watch_script(), WATCH_NAME, &[&switch_dir(id)])
}

pub fn stop_argv(id: u32) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, &[&switch_dir(id)])
}

/// `wpa_supplicant`-konfigurationen för en inloggning. Lösenordet skrivs som
/// NT-hash.
pub fn supplicant_conf(dir: &str, iface: &str, login: &EapLogin) -> String {
    let password = if crate::postgres::password_ok(&login.password) {
        login.password.as_str()
    } else {
        crate::mail::DEFAULT_PASSWORD
    };
    format!(
        "# Nätlabb: 802.1X-inloggning.\n\
         ctrl_interface={dir}/ctrl-{iface}\n\
         ap_scan=0\n\
         network={{\n\
         \x20 key_mgmt=IEEE8021X\n\
         \x20 eap=PEAP\n\
         \x20 identity=\"{}\"\n\
         \x20 password=hash:{}\n\
         \x20 phase2=\"auth=MSCHAPV2\"\n\
         \x20 eapol_flags=0\n\
         }}\n",
        login.identity.trim(),
        crate::fileserver::nt_hash(password)
    )
}

/// Skriver datorns inloggningsfil (gränssnittet och innehållet i base64).
pub fn client_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en datorns 802.1X-inloggning.
set -e
mkdir -p "$1"
printf '%s' "$3" | base64 -d > "$1/$2.conf"
chmod 600 "$1/$2.conf"
"#
}

/// Startar `wpa_supplicant` (körs i datorns namnrymd).
pub fn client_start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: loggar in med 802.1X på ett gränssnitt.
set -e
: > "$1/$2.log"
/usr/sbin/wpa_supplicant -B -D wired -i "$2" -c "$1/$2.conf" -P "$1/$2.pid" -f "$1/$2.log"
"#
}

/// Loggar ut (så att porten spärras) och stoppar `wpa_supplicant`.
pub fn client_stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: loggar ut 802.1X och stoppar wpa_supplicant.
[ -f "$1/$2.pid" ] || exit 0
/usr/sbin/wpa_cli -p "$1/ctrl-$2" -s "$1" -i "$2" logoff >/dev/null 2>&1 && sleep 1
pkill -F "$1/$2.pid" || exit 0
n=0
while pkill -0 -F "$1/$2.pid" 2>/dev/null && [ "$n" -lt 100 ]; do
    n=$((n + 1))
    sleep 0.05
done
exit 0
"#
}

pub fn client_setup_argv(n: &Node, iface: &str, login: &EapLogin) -> Vec<String> {
    let dir = client_dir(n.id);
    let conf = crate::services::base64(&supplicant_conf(&dir, iface, login));
    script_argv(client_setup_script(), CLIENT_SETUP_NAME, &[&dir, iface, &conf])
}

pub fn client_start_argv(id: u32, iface: &str) -> Vec<String> {
    script_argv(
        client_start_script(),
        CLIENT_START_NAME,
        &[&client_dir(id), iface],
    )
}

pub fn client_stop_argv(id: u32, iface: &str) -> Vec<String> {
    script_argv(client_stop_script(), CLIENT_STOP_NAME, &[&client_dir(id), iface])
}

/// Portarnas lägesfiler för liveinfon: portnamn och sökväg.
pub fn status_paths(t: &Topology, n: &Node) -> Vec<(String, String)> {
    ports(t, n)
        .into_iter()
        .enumerate()
        .map(|(i, p)| (p, format!("{}/eap{i}.status", switch_dir(n.id))))
        .collect()
}

/// Problem med 802.1X, för `validate`: nodens id och meddelandet.
pub fn problems(t: &Topology) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            let Some(n) = t.node(ep.node) else { continue };
            if ep.iface.dot1x && n.kind != NodeKind::Switch {
                out.push((
                    n.id,
                    format!(
                        "802.1X stöds bara på portar i en Linuxswitch, inte på {} ({}).",
                        n.name,
                        n.kind.label()
                    ),
                ));
            }
            if let Some(login) = &ep.iface.eap {
                if !n.creates_netns() {
                    out.push((
                        n.id,
                        format!(
                            "802.1X-inloggning går bara på en dator eller router, inte {}.",
                            n.name
                        ),
                    ));
                } else if !crate::mail::account_ok(login.identity.trim()) {
                    out.push((
                        n.id,
                        format!(
                            "802.1X-inloggningen på {} har inget giltigt användarnamn (gemener, \
                             siffror och . _ -), så den görs inte.",
                            n.name
                        ),
                    ));
                }
            }
        }
    }
    for n in &t.nodes {
        if !involved(t, n) {
            continue;
        }
        if !installed() {
            out.push((
                n.id,
                "hostapd eller wpasupplicant är inte installerat, så 802.1X går inte att använda. \
                 Installera paketen hostapd och wpasupplicant."
                    .into(),
            ));
        }
        if ports(t, n).is_empty() {
            continue;
        }
        let Some(c) = config(n) else {
            out.push((
                n.id,
                format!(
                    "{} har 802.1X-portar men ingen giltig managementadress (t.ex. 10.0.0.250/24) \
                     och RADIUS-server, så portarna förblir spärrade.",
                    n.name
                ),
            ));
            continue;
        };
        let secret = n.switch.dot1x.as_ref().map(|d| d.secret.trim()).unwrap_or("");
        if !secret.is_empty() && !crate::radius::secret_ok(secret) {
            out.push((
                n.id,
                "Den delade hemligheten får bara ha bokstäver, siffror och . _ - (högst 64).".into(),
            ));
        }
        let server = t.nodes.iter().find_map(|m| {
            let s = m.ns.services.iter().find(|s| crate::radius::is_radius(s))?;
            crate::radius::addresses(t, m).contains(&c.server).then_some(s)
        });
        match server {
            None => out.push((
                n.id,
                format!(
                    "Ingen RADIUS-server har adressen {}, så ingen kan logga in.",
                    c.server
                ),
            )),
            Some(s) if crate::radius::secret_or_default(&s.radius_secret) != c.secret => out.push((
                n.id,
                format!(
                    "{}s delade hemlighet är inte densamma som RADIUS-serverns, så ingen kan logga in.",
                    n.name
                ),
            )),
            Some(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Dot1x;

    #[test]
    fn regelverket_tolkas_bara_nar_det_ar_exakt() {
        let ports = vec!["v-pc1".to_string(), "v-pc2".to_string()];
        let s = script(3, &ports);
        assert_eq!(parse_script(&s), Some(3));
        assert_eq!(parse_script(&format!("{s}flush ruleset\n")), None);
        assert_eq!(parse_script(&s.replace("drop", "accept")), None);
        assert_eq!(parse_script(&s.replace("natlabb_1x_3", "filter")), None);
        assert_eq!(parse_script(&s.replace("v-pc1", "a\"; flush")), None);
        assert!(script(3, &[]).is_empty());
    }

    #[test]
    fn inloggningen_skriver_bara_hashen() {
        let c = supplicant_conf(
            "/run/natlabb/dot1x/c1",
            "eth0",
            &EapLogin {
                identity: "anna".into(),
                password: "Password".into(),
            },
        );
        assert!(c.contains("password=hash:A4F49C406510BDCAB6824EE7C30FD852\n"));
        assert!(!c.contains("Password\n"));
    }

    #[test]
    fn installningarna_kontrolleras() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        t.add_link(sw, pc);
        let l = &mut t.links[0];
        l.a.iface.dot1x = true;
        l.b.iface.eap = Some(EapLogin {
            identity: "anna".into(),
            password: "x".into(),
        });
        let n = t.node(sw).unwrap().clone();
        assert_eq!(ports(&t, &n).len(), 1);
        assert!(config(&n).is_none());
        assert!(problems(&t).iter().any(|p| p.1.contains("spärrade")));
        t.node_mut(sw).unwrap().switch.dot1x = Some(Dot1x {
            address: "10.0.0.250/24".into(),
            server: "10.0.0.1".into(),
            secret: String::new(),
            vlan: None,
        });
        let n = t.node(sw).unwrap();
        assert_eq!(config(n).unwrap().secret, "natlabb");
        assert!(problems(&t).iter().any(|p| p.1.contains("Ingen RADIUS-server")));
        assert!(dir_ok(&switch_dir(3), 's') && !dir_ok("/run/natlabb/dot1x/s3/x", 's'));
    }
}
