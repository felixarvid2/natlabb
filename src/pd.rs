//! DHCPv6 med prefixdelegering (DHCPv6-PD): leverantören ger kundens router
//! ett helt nät, och routern delar upp det i /64 till sina LAN-portar.
//!
//! - **Leverantören** kör `kea-dhcp6` (dnsmasq kan inte dela ut prefix). Kea
//!   lägger inga rutter, så en slinga läser lånefilen och lägger rutten till
//!   varje delegerat prefix via kundens länklokala adress.
//! - **Kunden** kör `dhclient -6 -P`. En slinga läser lånefilen, ger varje
//!   LAN-port sitt /64 och tar bort de gamla när prefixet byts. `dnsmasq`
//!   annonserar det som porten har (SLAAC) och fasar ut det borttagna.
//!
//! Allt ligger i `/run/natlabb/pd/<nod>/` och körs i nodens namnrymd. Kea får
//! en egen mountnamnrymd, så att datorns `/etc/kea` och `/var/lib/kea` inte
//! rörs. Svaren från nätet är inte att lita på: bara rader med en fast form
//! tas emot och inget tolkas av skalet.

use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use crate::dhcp;
use crate::model::{Node, NodeId, Topology};

/// Programmet på leverantörssidan.
pub const SERVER: &str = "kea-dhcp6";
pub const SERVER_PACKAGE: &str = "kea-dhcp6-server";
pub const RUN_DIR: &str = "/run/natlabb/pd";
/// Numret (`proto`) alla rutter får.
pub const PROTO: &str = "158";
/// Prefixlängden som delegeras om inget anges.
pub const DEFAULT_LEN: u8 = 56;

/// `$0` i skripten.
pub const SERVER_NAME: &str = "natlabb-pd-server";
pub const CLIENT_NAME: &str = "natlabb-pd-client";
pub const STOP_NAME: &str = "natlabb-pd-stop";
pub const SHOW_NAME: &str = "natlabb-pd-show";

/// Leverantörens sida: delar ut prefix på ett gränssnitt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PdServer {
    /// Gränssnittet mot kunderna. Det behöver en IPv6-adress med /64.
    pub iface: String,
    /// Nätet prefixen tas ur, t.ex. `fd00:100::/48`.
    pub pool: String,
    /// Längden på varje delegerat prefix (48-64). 0 = 56.
    #[serde(default, skip_serializing_if = "is_zero8")]
    pub len: u8,
    /// Lånetid i sekunder. 0 = en timme.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub lease_secs: u32,
}

/// Kundens sida: begär ett prefix och delar upp det.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PdClient {
    /// Gränssnittet mot leverantören.
    pub iface: String,
    /// LAN-portarna, i ordning: den första får prefixets första /64.
    pub lans: Vec<String>,
}

fn is_zero8(x: &u8) -> bool {
    *x == 0
}

fn is_zero32(x: &u32) -> bool {
    *x == 0
}

impl PdServer {
    pub fn delegated(&self) -> u8 {
        if self.len == 0 { DEFAULT_LEN } else { self.len }
    }

    pub fn lease(&self) -> u32 {
        if self.lease_secs == 0 {
            dhcp::DEFAULT_LEASE
        } else {
            self.lease_secs
        }
    }
}

/// `nät/längd` för en pool, om texten går att använda.
pub fn pool_of(text: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip, len) = dhcp::split_cidr6(text.trim())?;
    let usable = !ip.is_unspecified() && !ip.is_unicast_link_local() && !ip.is_multicast();
    (usable && (16..=63).contains(&len) && dhcp::prefix6(ip, len) == ip).then_some((ip, len))
}

/// Antalet /64 som ryms i ett delegerat prefix med längden `len`.
pub fn nets_in(len: u8) -> u64 {
    1u64 << 64u8.saturating_sub(len).min(32)
}

pub fn server_of(n: &Node) -> Option<&PdServer> {
    n.ns.pd_server.as_ref().filter(|_| n.creates_netns())
}

pub fn client_of(n: &Node) -> Option<&PdClient> {
    n.ns.pd_client.as_ref().filter(|_| n.creates_netns())
}

/// Finns programmet på leverantörssidan?
pub fn server_installed() -> bool {
    crate::deps::find_in_path(SERVER).is_some()
}

pub fn dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Är `p` en tjänstekatalog för DHCPv6-PD?
pub fn dir_ok(p: &str) -> bool {
    p.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|r| {
            !r.is_empty()
                && !r.starts_with(['.', '-'])
                && r.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        })
}

/// Kundens `dhclient`-filer: (pid-fil, lånefil).
pub fn client_paths(node: &str, iface: &str) -> (String, String) {
    let base = format!("{}{node}.{iface}.pd", crate::dhclient::PREFIX);
    (format!("{base}.pid"), format!("{base}.leases"))
}

/// Keas konfiguration. `subnet` är /64:an på gränssnittet mot kunderna.
pub fn server_config(s: &PdServer, subnet: (Ipv6Addr, u8)) -> Option<String> {
    let (pool, len) = pool_of(&s.pool)?;
    let valid = s.lease().max(60);
    let config = serde_json::json!({ "Dhcp6": {
        "interfaces-config": {
            "interfaces": [s.iface],
            "service-sockets-require-all": true,
            "service-sockets-max-retries": 20,
            "service-sockets-retry-wait-time": 500,
        },
        "lease-database": {
            "type": "memfile",
            "persist": true,
            "name": "/var/lib/kea/kea-leases6.csv",
        },
        "valid-lifetime": valid,
        "preferred-lifetime": valid / 8 * 5,
        "renew-timer": valid / 2,
        "rebind-timer": valid / 5 * 4,
        "subnet6": [{
            "id": 1,
            "subnet": format!("{}/{}", dhcp::prefix6(subnet.0, subnet.1), subnet.1),
            "interface": s.iface,
            "pd-pools": [{
                "prefix": pool.to_string(),
                "prefix-len": len,
                "delegated-len": s.delegated(),
            }],
        }],
        "loggers": [{
            "name": "kea-dhcp6",
            "output_options": [{ "output": "/var/log/kea/kea-dhcp6.log" }],
            "severity": "INFO",
        }],
    }});
    serde_json::to_string_pretty(&config).ok()
}

/// Startar Kea och slingan som lägger rutterna. Argument: tjänstekatalogen,
/// gränssnittet och konfigurationen (base64). Körs i nodens namnrymd.
/// Ändras konfigurationen töms leasedatabasen: Kea förnyar annars gamla lån,
/// t.ex. med fel längd.
pub fn server_script() -> &'static str {
    r#"d="$1"; ifc="$2"
set -f
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
mkdir -p "$d/etc" "$d/lib" "$d/log" "$d/run" "$d/lock" || exit 1
conf=$(printf %s "$3" | base64 -d) || exit 1
l="$d/lib/kea-leases6.csv"
[ "$conf" = "$(cat "$d/etc/kea-dhcp6.conf" 2>/dev/null)" ] || rm -f "$l" "$l.1" "$l.2" "$l.completed" "$l.output"
printf '%s\n' "$conf" > "$d/etc/kea-dhcp6.conf" || exit 1
rm -f "$d/kea.pid" "$d/routes.pid" "$d/log/kea-dhcp6.log" "$d/run/kea-dhcp6.kea-dhcp6.pid" "$d/lock/logger_lockfile"
unshare -m --propagation private sh -c 'mount -t tmpfs -o mode=755 tmpfs /var/lib && mount -t tmpfs -o mode=755 tmpfs /var/log && mkdir /var/lib/kea /var/log/kea && mount --bind "$1/lib" /var/lib/kea && mount --bind "$1/log" /var/log/kea && mount --bind "$1/etc" /etc/kea && mkdir -p /run/kea /run/lock/kea && mount --bind "$1/run" /run/kea && mount --bind "$1/lock" /run/lock/kea && echo $$ > "$1/kea.pid" && KEA_LOCKFILE_DIR=/run/lock/kea exec kea-dhcp6 -c /etc/kea/kea-dhcp6.conf' kea "$d" </dev/null >"$d/error.log" 2>&1 &
i=0
until grep -q DHCP6_STARTED "$d/log/kea-dhcp6.log" 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 150 ] || { [ -s "$d/kea.pid" ] && ! kill -0 "$(cat "$d/kea.pid")" 2>/dev/null; }; then
    cat "$d/error.log" "$d/log/kea-dhcp6.log" >&2
    [ -s "$d/kea.pid" ] && kill "$(cat "$d/kea.pid")" 2>/dev/null
    exit 1
  fi
  sleep 0.2
done
leases() {
  [ -f "$d/lib/kea-leases6.csv" ] || return 0
  awk -F, -v now="$(date +%s)" '
    function hex(s,   i, v, d) {
      v = 0
      for (i = 1; i <= length(s); i++) {
        d = index("0123456789abcdef", tolower(substr(s, i, 1)))
        if (!d) return -1
        v = v * 16 + d - 1
      }
      return v
    }
    NR == 1 { for (i = 1; i <= NF; i++) c[$i] = i; next }
    c["lease_type"] && $c["lease_type"] == 2 && $c["address"] ~ /^[0-9a-f:]+$/ && $c["prefix_len"] ~ /^[0-9]+$/ {
      k = $c["address"] "/" $c["prefix_len"]
      ok[k] = ($c["state"] + 0 == 0 && $c["valid_lifetime"] + 0 > 0 && $c["expire"] + 0 > now + 0)
      mac[k] = tolower($c["hwaddr"])
    }
    END {
      for (k in ok) {
        if (!ok[k] || split(mac[k], x, ":") != 6) continue
        for (i = 1; i <= 6; i++) { b[i] = hex(x[i]); if (b[i] < 0 || length(x[i]) != 2) break }
        if (i <= 6) continue
        f = (int(b[1] / 2) % 2) ? b[1] - 2 : b[1] + 2
        printf "%s %s fe80::%x:%x:%x:%x\n", k, mac[k], f * 256 + b[2], b[3] * 256 + 255, 254 * 256 + b[4], b[5] * 256 + b[6]
      }
    }
  ' "$d/lib/kea-leases6.csv"
}
routes() {
  have=$(ip -6 route show dev "$ifc" proto 158 | awk '$2 == "via" { print $1 }')
  trap 'exit 0' TERM INT HUP
  while :; do
    new=$(leases)
    list=""
    rows=""
    set -- $new
    while [ "$#" -ge 3 ]; do
      via=$(ip -6 neigh show dev "$ifc" | awk -v m="$2" '$1 ~ /^fe80:/ && $2 == "lladdr" && $3 == m { print $1; exit }')
      [ -n "$via" ] || via="$3"
      if ip -6 route replace "$1" via "$via" dev "$ifc" proto 158; then
        list="$list $1"
        rows="$rows$1 $via $2
"
      fi
      shift 3
    done
    for p in $have; do
      case " $list " in *" $p "*) ;; *) ip -6 route del "$p" proto 158 ;; esac
    done
    have="$list"
    printf %s "$rows" > "$d/routes"
    sleep 2
  done
}
(exec </dev/null >/dev/null 2>&1; routes) &
echo $! > "$d/routes.pid"
"#
}

/// Skalfunktionen `pd_plan LÅNEFIL NU "LAN ..."`: ur det nyaste lånet skrivs
/// `prefix P/L SLUT` och en rad `lan GRÄNSSNITT ADRESS/64` per port som får
/// ett /64.
pub const LEASE_PARSER: &str = r#"pd_plan() {
  [ -f "$1" ] || return 0
  awk -v now="$2" -v lans="$3" '
    function hex(s,   i, v, d) {
      v = 0
      for (i = 1; i <= length(s); i++) {
        d = index("0123456789abcdef", tolower(substr(s, i, 1)))
        if (!d) return -1
        v = v * 16 + d - 1
      }
      return v
    }
    /^lease6 [{]$/ { open = 1; pd = 0; best = ""; bp = 0; ip = 0; next }
    open && /^[}]$/ { if (pd) { A = best; E = be }; open = 0; next }
    open && /^[ \t]+ia-pd / { pd = 1; next }
    open && /^[ \t]+iaprefix [0-9a-fA-F:]+\/[0-9]+ [{]$/ { ip = 1; cur = $2; st = ""; life = ""; pref = 0; next }
    ip && /^[ \t]+starts [0-9]+;$/ { st = $2 + 0; next }
    ip && /^[ \t]+preferred-life [0-9]+;$/ { pref = $2 + 0; next }
    ip && /^[ \t]+max-life [0-9]+;$/ { life = $2 + 0; next }
    ip && /^[ \t]+[}]$/ {
      ip = 0
      if (st != "" && life > 0 && st + life > now + 0 && (best == "" || st + pref > bp)) { best = cur; be = st + life; bp = st + pref }
    }
    END {
      if (split(A, p, "/") != 2) exit
      len = p[2] + 0
      if (p[2] !~ /^[0-9]+$/ || len < 48 || len > 64) exit
      a = tolower(p[1])
      if (a ~ /^[fF][eE][89ab]/ || a ~ /^ff/ || a !~ /^[0-9a-f:]+$/ || a !~ /:/) exit
      if (index(a, "::")) {
        split(a, h, "::")
        nl = split(h[1], l, ":")
        nr = split(h[2], r, ":")
      } else {
        nl = split(a, l, ":")
        nr = 0
        if (nl != 8) exit
      }
      if (nl + nr > 8) exit
      for (i = 1; i <= 8; i++) g[i] = 0
      for (i = 1; i <= nl; i++) g[i] = hex(l[i])
      for (i = 1; i <= nr; i++) g[8 - nr + i] = hex(r[i])
      for (i = 1; i <= 8; i++) if (g[i] < 0 || g[i] > 65535) exit
      size = 1
      for (i = len; i < 64; i++) size *= 2
      base = g[4] - (g[4] % size)
      printf "prefix %s %.0f\n", A, E
      n = split(lans, port, " ")
      for (i = 1; i <= n && i <= size; i++)
        printf "lan %s %x:%x:%x:%x::1/64\n", port[i], g[1], g[2], g[3], base + i - 1
    }
  ' "$1"
}
"#;

/// Kundens slinga. Argument: tjänstekatalogen, lånefilen och LAN-portarna.
const CLIENT_LOOP: &str = r#"d="$1"; lease="$2"; shift 2; lans="$*"
set -f
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
mkdir -p "$d" || exit 1
rm -f "$d/state" "$d/helper.pid"
apply() {
  old=""; oldp=""
  undo() {
    printf '%s\n' "$old" | while read -r kind a b; do
      [ "$kind" = lan ] || continue
      printf '%s\n' "$1" | grep -qxF "lan $a $b" || ip -6 addr del "$b" dev "$a"
    done
  }
  trap 'undo ""; [ -n "$oldp" ] && ip -6 route del unreachable "$oldp" proto 158; rm -f "$d/state"; exit 0' TERM INT HUP
  while :; do
    new=$(pd_plan "$lease" "$(date +%s)" "$lans")
    if [ "$new" != "$old" ]; then
      undo "$new"
      p=$(printf '%s\n' "$new" | awk '$1 == "prefix" { print $2 }')
      if [ "$p" != "$oldp" ]; then
        [ -n "$oldp" ] && ip -6 route del unreachable "$oldp" proto 158
        [ -n "$p" ] && ip -6 route replace unreachable "$p" proto 158
        oldp="$p"
      fi
      printf '%s\n' "$new" | while read -r kind a b; do
        [ "$kind" = lan ] && ip -6 addr replace "$b" dev "$a"
      done
      printf '%s\n' "$new" > "$d/state"
      old="$new"
    fi
    sleep 1
  done
}
(exec </dev/null >/dev/null 2>&1; apply) &
echo $! > "$d/helper.pid"
"#;

pub fn client_script() -> String {
    format!("{LEASE_PARSER}{CLIENT_LOOP}")
}

/// Stoppar det som pid-filerna pekar ut. Argument: tjänstekatalogen och
/// filerna. En process dödas bara om den hör hit: katalogen eller pid-filen
/// står bland argumenten, eller så är det Kea.
pub fn stop_script() -> &'static str {
    r#"d="$1"; shift
for f in "$@"; do
  p=$(cat "$f" 2>/dev/null)
  case "$p" in ''|*[!0-9]*) continue ;; esac
  mine() { tr '\0' '\n' < "/proc/$p/cmdline" 2>/dev/null | grep -qF -e "$d/" -e "$f" || [ "$(cat "/proc/$p/comm" 2>/dev/null)" = kea-dhcp6 ]; }
  mine || continue
  kill "$p" 2>/dev/null
  i=0
  while kill -0 "$p" 2>/dev/null && mine && [ "$i" -lt 50 ]; do
    i=$((i + 1))
    sleep 0.1
  done
  kill -9 "$p" 2>/dev/null
  rm -f "$f"
done
exit 0
"#
}

/// Raden i förhandsvisningen för det `argv` startar.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == server_script() => {
            Some(format!("startar prefixleverantören på {ns}"))
        }
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == client_script() => {
            Some(format!("startar prefixklienten på {ns}"))
        }
        _ => None,
    }
}

/// Läser läget i det byggda nätet. Argument: tjänstekatalogen.
pub fn show_script() -> &'static str {
    r#"d="$1"
echo "--- leases ---"
cat "$d/lib/kea-leases6.csv" 2>/dev/null
echo "--- routes ---"
cat "$d/routes" 2>/dev/null
echo "--- lan ---"
cat "$d/state" 2>/dev/null
exit 0
"#
}

fn sh(script: &str, name: &str, args: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut a: Vec<String> = ["sh", "-c", script, name].map(String::from).to_vec();
    a.extend(args);
    a
}

/// argv (i nodens namnrymd) som startar leverantörssidan.
pub fn server_argv(node: &str, s: &PdServer, subnet: (Ipv6Addr, u8)) -> Option<Vec<String>> {
    let config = server_config(s, subnet)?;
    Some(sh(
        server_script(),
        SERVER_NAME,
        [dir(node), s.iface.clone(), crate::services::base64(&config)],
    ))
}

/// argv (i nodens namnrymd) som startar kundens slinga.
pub fn client_argv(node: &str, c: &PdClient) -> Vec<String> {
    let (_, lease) = client_paths(node, &c.iface);
    let args = [dir(node), lease].into_iter().chain(c.lans.iter().cloned());
    sh(&client_script(), CLIENT_NAME, args)
}

/// argv för `dhclient` som begär prefixet.
pub fn dhclient_argv(node: &str, c: &PdClient) -> Vec<String> {
    let (pid, lease) = client_paths(node, &c.iface);
    [
        "dhclient",
        "-6",
        "-P",
        "-nw",
        "-pf",
        &pid,
        "-lf",
        &lease,
        "-cf",
        "/dev/null",
        "-sf",
        crate::dhclient::NO_SCRIPT,
        &c.iface,
    ]
    .map(String::from)
    .to_vec()
}

/// Pid-filen för `dnsmasq` som annonserar LAN-portarnas prefix.
pub fn ra_pid(node: &str) -> String {
    format!("{}/ra.pid", dir(node))
}

/// argv för `dnsmasq`: annonserar det prefix porten har just nu.
pub fn ra_argv(node: &str, c: &PdClient) -> Vec<String> {
    let d = dir(node);
    let mut a: Vec<String> = [
        "dnsmasq",
        "--port=0",
        "--bind-interfaces",
        "--except-interface=lo",
        "--conf-file=/dev/null",
        "--no-hosts",
        "--no-resolv",
        "--enable-ra",
        "--user=root",
        "--group=root",
    ]
    .map(String::from)
    .to_vec();
    a.push(format!("--pid-file={}", ra_pid(node)));
    a.push(format!("--dhcp-leasefile={d}/ra.leases"));
    a.push(format!("--log-facility={d}/ra.log"));
    for lan in &c.lans {
        a.push(format!("--interface={lan}"));
        a.push(format!("--dhcp-range=::,constructor:{lan},ra-only,64,600s"));
    }
    a
}

fn stop(node: &str, files: Vec<String>) -> Vec<String> {
    sh(stop_script(), STOP_NAME, std::iter::once(dir(node)).chain(files))
}

/// argv som stoppar leverantörssidan.
pub fn server_stop_argv(node: &str) -> Vec<String> {
    let d = dir(node);
    stop(node, vec![format!("{d}/routes.pid"), format!("{d}/kea.pid")])
}

/// argv som stoppar kundens slinga, annonser och `dhclient`.
pub fn client_stop_argv(node: &str, c: &PdClient) -> Vec<String> {
    let (pid, _) = client_paths(node, &c.iface);
    stop(node, vec![format!("{}/helper.pid", dir(node)), ra_pid(node), pid])
}

/// argv som bara stoppar `dhclient`, så att en ny kan begära om prefixet.
/// Lånefilen ligger kvar.
pub fn kick_argv(node: &str, c: &PdClient) -> Vec<String> {
    stop(node, vec![client_paths(node, &c.iface).0])
}

/// argv (i nodens namnrymd) som läser läget.
pub fn show_argv(node: &str) -> Vec<String> {
    let mut a: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
    a.extend(sh(show_script(), SHOW_NAME, [dir(node)]));
    a
}

/// Ett delegerat prefix i det byggda nätet.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Lease {
    pub prefix: String,
    /// Kundens MAC-adress mot leverantören.
    pub mac: String,
    /// Sekunder kvar, 0 = utgånget.
    pub left: u64,
}

/// Läget i en nod.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Live {
    /// Leverantörens lån.
    pub leases: Vec<Lease>,
    /// Rutterna leverantören har lagt: `(prefix, nästa hopp)`.
    pub routes: Vec<(String, String)>,
    /// Kundens prefix.
    pub prefix: Option<String>,
    /// Kundens LAN-portar: `(gränssnitt, adress)`.
    pub lans: Vec<(String, String)>,
}

/// Tolkar utskriften av [`show_script`]. `now` är sekunder sedan 1970.
pub fn parse_show(out: &str, now: u64) -> Live {
    let mut live = Live::default();
    let mut part = "";
    let mut columns: Vec<&str> = Vec::new();
    for line in out.lines() {
        if let Some(p) = line.strip_prefix("--- ").and_then(|l| l.strip_suffix(" ---")) {
            part = p;
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        match part {
            "leases" => {
                let f: Vec<&str> = line.split(',').collect();
                if columns.is_empty() {
                    columns = f;
                    continue;
                }
                let get = |name: &str| {
                    columns
                        .iter()
                        .position(|c| *c == name)
                        .and_then(|i| f.get(i))
                        .copied()
                        .unwrap_or_default()
                };
                if get("lease_type") != "2" {
                    continue;
                }
                let prefix = format!("{}/{}", get("address"), get("prefix_len"));
                // Den senaste raden för ett prefix gäller.
                live.leases.retain(|l| l.prefix != prefix);
                let valid: u64 = get("valid_lifetime").parse().unwrap_or(0);
                let expire: u64 = get("expire").parse().unwrap_or(0);
                if get("state") == "0" && valid > 0 && expire > now {
                    live.leases.push(Lease {
                        prefix,
                        mac: get("hwaddr").to_string(),
                        left: expire - now,
                    });
                }
            }
            "routes" if w.len() >= 2 => live.routes.push((w[0].into(), w[1].into())),
            "lan" => match w.as_slice() {
                ["prefix", p, ..] => live.prefix = Some((*p).into()),
                ["lan", i, a] => live.lans.push(((*i).into(), (*a).into())),
                _ => {}
            },
            _ => {}
        }
    }
    live
}

/// Gränssnitten i noden som de heter i kärnan.
fn ifaces(t: &Topology, n: &Node) -> Vec<String> {
    let mut v: Vec<String> = t
        .links_of(n.id)
        .filter_map(|l| {
            let (me, other) = l.ends_for(n.id)?;
            let name = t.placement(me, other)?.ifname;
            let subs = me.iface.vlans.iter().map(|s| format!("{name}.{}", s.vid));
            Some(std::iter::once(name.clone()).chain(subs).collect::<Vec<_>>())
        })
        .flatten()
        .collect();
    v.sort();
    v
}

/// Gränssnittets första globala IPv6-adress med prefix, ur ritningen.
pub fn address6(t: &Topology, n: &Node, ifname: &str) -> Option<(Ipv6Addr, u8)> {
    let global = |v: &[String]| {
        v.iter()
            .filter_map(|a| dhcp::split_cidr6(a.trim()))
            .find(|(ip, _)| !ip.is_unicast_link_local())
    };
    t.links_of(n.id).find_map(|l| {
        let (me, other) = l.ends_for(n.id)?;
        let name = t.placement(me, other)?.ifname;
        if name == ifname {
            return global(&me.iface.addrs);
        }
        me.iface
            .vlans
            .iter()
            .find(|s| format!("{name}.{}", s.vid) == ifname)
            .and_then(|s| global(&s.addrs))
    })
}

/// Fel och varningar: `(är fel, nod, text)`. Att programmen saknas kontrolleras
/// för sig.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    let segs = crate::addressing::l2_segments(t);
    for n in &t.nodes {
        let name = &n.name;
        let mut push = |error: bool, text: String| out.push((error, n.id, text));
        if n.ns.pd_server.is_none() && n.ns.pd_client.is_none() {
            continue;
        }
        if !n.creates_netns() {
            push(
                true,
                format!("Prefixdelegering kräver en router med egen namnrymd, inte `{name}`."),
            );
            continue;
        }
        if n.ns.disable_ipv6 {
            push(
                true,
                format!("`{name}` har prefixdelegering men IPv6 är avstängt i enheten."),
            );
        }
        if !n.ns.forwarding {
            push(
                false,
                format!("`{name}` har prefixdelegering men vidarebefordrar inte trafik."),
            );
        }
        let names = ifaces(t, n);
        if let Some(s) = &n.ns.pd_server {
            if !names.contains(&s.iface) {
                push(
                    true,
                    format!(
                        "Prefixdelegering i `{name}`: gränssnittet `{}` finns inte.",
                        s.iface
                    ),
                );
            } else if address6(t, n, &s.iface).is_none_or(|(_, l)| l != 64) {
                push(
                    true,
                    format!(
                        "Prefixdelegering i `{name}`: ge `{}` en IPv6-adress med /64, t.ex. 2001:db8:1::1/64.",
                        s.iface
                    ),
                );
            }
            match pool_of(&s.pool) {
                None => push(
                    true,
                    format!("Prefixdelegering i `{name}`: poolen ska vara ett nät som fd00:100::/48."),
                ),
                Some((_, len)) => {
                    if !(48..=64).contains(&s.delegated()) || s.delegated() <= len {
                        push(
                            true,
                            format!(
                                "Prefixdelegering i `{name}`: delegerad längd ska vara 48-64 och längre än poolens /{len}."
                            ),
                        );
                    }
                }
            }
            if s.lease_secs != 0 && s.lease_secs < 60 {
                push(
                    true,
                    format!("Prefixdelegering i `{name}`: lånetiden ska vara minst 60 sekunder."),
                );
            }
            if !n.ns.ra.iter().any(|r| r.iface == s.iface) {
                push(
                    false,
                    format!(
                        "`{name}` annonserar inte på `{}`: kunden får ingen standardrutt. Lägg till en router advertisement där.",
                        s.iface
                    ),
                );
            }
        }
        if let Some(c) = &n.ns.pd_client {
            if !names.contains(&c.iface) {
                push(
                    true,
                    format!(
                        "Prefixdelegering i `{name}`: gränssnittet `{}` finns inte.",
                        c.iface
                    ),
                );
            }
            if n.ns.pppoe.as_ref().is_some_and(|p| p.iface == c.iface) || c.iface.starts_with("ppp") {
                push(true, format!("Prefixdelegering i `{name}` går inte över PPPoE."));
            }
            if c.lans.is_empty() {
                push(
                    true,
                    format!("Prefixdelegering i `{name}`: ange minst en LAN-port."),
                );
            }
            for (i, lan) in c.lans.iter().enumerate() {
                if !names.contains(lan) {
                    push(
                        true,
                        format!("Prefixdelegering i `{name}`: LAN-porten `{lan}` finns inte."),
                    );
                } else if *lan == c.iface || c.lans[..i].contains(lan) {
                    push(
                        true,
                        format!("Prefixdelegering i `{name}`: `{lan}` är redan använd."),
                    );
                } else if n.ns.ra.iter().any(|r| r.iface == *lan) {
                    push(
                        true,
                        format!(
                            "`{name}` annonserar redan på `{lan}`. Ta bort den annonsen, prefixet delegeras."
                        ),
                    );
                }
            }
            // Leverantörer i samma nät som WAN-porten.
            let server = segs
                .iter()
                .find(|seg| {
                    seg.ends.iter().any(|(l, node, vid)| {
                        *node == n.id && port_name(t, *l, n.id, *vid).as_deref() == Some(c.iface.as_str())
                    })
                })
                .into_iter()
                .flat_map(|seg| &seg.ends)
                .filter(|(_, node, _)| *node != n.id)
                .find_map(|(_, node, _)| t.node(*node).and_then(server_of));
            match server {
                None => push(
                    false,
                    format!(
                        "`{name}` hittar ingen leverantör med prefixdelegering på `{}`.",
                        c.iface
                    ),
                ),
                Some(s) => {
                    let room = nets_in(s.delegated());
                    if (c.lans.len() as u64) > room {
                        push(
                            false,
                            format!(
                                "`{name}` får ett /{} som räcker till {room} av {} LAN-portar: varje LAN behöver ett eget /64.",
                                s.delegated(),
                                c.lans.len()
                            ),
                        );
                    }
                }
            }
        }
    }
    out
}

fn port_name(t: &Topology, link: crate::model::LinkId, node: NodeId, vid: Option<u16>) -> Option<String> {
    let l = t.links.iter().find(|l| l.id == link)?;
    let (me, other) = l.ends_for(node)?;
    let name = t.placement(me, other)?.ifname;
    Some(match vid {
        Some(v) => format!("{name}.{v}"),
        None => name,
    })
}

#[cfg(test)]
mod tests;
