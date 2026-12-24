//! PPPoE: en leverantörsrouter som tar emot uppringningar (`pppoe-server` ur
//! rp-pppoe) och en kundrouter som ringer upp (`pppd` med kärnans
//! PPPoE-modul). Inloggningen är CHAP.
//!
//! Kundroutern får adress, standardrutt och MTU 1492 på `ppp0`, maskerar
//! trafiken från LAN:et dit och klämmer TCP:s MSS. Varje nod får egna kataloger:
//!
//! ```text
//! /run/natlabb/pppoe/<nod>/client/   options, etc/ (blir /etc/ppp), client.log, pid
//! /run/natlabb/pppoe/<nod>/server/   options, etc/, server.log, session.log, pid
//! ```
//!
//! `pppd` läser alltid filer under `/etc/ppp` (och kör datorns egna skript i
//! `ip-up.d`, som bland annat startar om tjänster) och skriver pid-filer och en
//! databas i `/run`. Därför körs programmen i en egen mountnamnrymd, där
//! `/etc/ppp` är en bindning mot nodens katalog och `/run` är ett eget tmpfs.
//! Lösenorden står bara i `etc/chap-secrets` (0600), aldrig på `pppd`:s
//! kommandorad.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::frr::{iface_name_ok, interfaces};
use crate::model::{Node, NodeId, NodeKind, Topology};
use crate::services::base64;

/// Mappen för nodernas PPPoE-kataloger.
pub const RUN_DIR: &str = "/run/natlabb/pppoe";
/// `$0` i skriptet som skriver filerna (de har lösenord).
pub const SETUP_NAME: &str = "natlabb-pppoe";
/// `$0` i startskriptet för leverantörssidan.
pub const SERVER_NAME: &str = "natlabb-pppoe-server";
/// `$0` i startskriptet för kundsidan.
pub const CLIENT_NAME: &str = "natlabb-pppoe-client";
/// `$0` i stoppskriptet.
pub const STOP_NAME: &str = "natlabb-pppoe-stop";
/// `$0` i skriptet som läser tillståndet.
pub const SHOW_NAME: &str = "natlabb-pppoe-show";
/// nftables-tabellen på kundroutern (NAT och MSS).
pub const TABLE: &str = "natlabb_pppoe";
/// Kundrouterns PPP-gränssnitt. Varje namnrymd numrerar sina egna från 0.
pub const PPP_IFACE: &str = "ppp0";
/// MTU och MRU på PPPoE: 1500 minus 8 byte för PPPoE och PPP.
pub const MTU: u16 = 1492;
/// Största TCP-segment genom länken: MTU minus 40 byte för IP och TCP.
pub const MSS: u16 = MTU - 40;
/// Serverns namn i CHAP.
pub const AC_NAME: &str = "natlabb";
/// Standardvärden för leverantörssidan.
pub const DEFAULT_LOCAL: &str = "10.64.0.1";
pub const DEFAULT_POOL: &str = "10.64.0.100";
pub const DEFAULT_POOL_SIZE: u16 = 50;
/// Flest samtidiga sessioner.
pub const MAX_POOL: u16 = 200;
/// Lösenordet när inget angetts.
pub const DEFAULT_PASSWORD: &str = "natlabb";

/// Ett konto hos leverantören.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct PppoeAccount {
    /// Användarnamnet, t.ex. `anna`.
    pub name: String,
    /// Lösenordet. Tomt = `natlabb`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Fast adress. Tom = en ur poolen.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub address: String,
}

/// Leverantörsroutern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct PppoeServer {
    /// Gränssnittet mot kunderna, t.ex. `eth0`.
    pub iface: String,
    /// Routerns adress i alla sessioner.
    pub local: String,
    /// Poolens första adress.
    pub pool_start: String,
    /// Antal adresser i poolen (och högsta antalet sessioner).
    pub pool_size: u16,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<PppoeAccount>,
}

impl Default for PppoeServer {
    fn default() -> Self {
        PppoeServer {
            iface: "eth0".into(),
            local: DEFAULT_LOCAL.into(),
            pool_start: DEFAULT_POOL.into(),
            pool_size: DEFAULT_POOL_SIZE,
            accounts: Vec::new(),
        }
    }
}

/// Kundroutern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct PppoeClient {
    /// WAN-gränssnittet som ringer upp.
    pub iface: String,
    pub username: String,
    /// Lösenordet. Tomt = `natlabb`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Ingen NAT av LAN-trafiken ut genom `ppp0`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_nat: bool,
}

impl Default for PppoeClient {
    fn default() -> Self {
        PppoeClient {
            iface: "eth0".into(),
            username: "anna".into(),
            password: String::new(),
            no_nat: false,
        }
    }
}

/// Lösenordet som används: det angivna, annars standardlösenordet.
fn password(s: &str) -> &str {
    if s.is_empty() { DEFAULT_PASSWORD } else { s }
}

/// Loggar kundens lösenord in på kontots? Tomt räknas som standardlösenordet.
pub(crate) fn same_password(account: &str, client: &str) -> bool {
    password(account) == password(client)
}

/// Går lösenordet att skriva i `chap-secrets`? Citattecken och bakstreck tolkas
/// av `pppd`, och ett `@` först betyder att lösenordet ligger i en fil.
pub fn password_ok(s: &str) -> bool {
    s.is_empty()
        || (s.len() <= 64
            && !s.starts_with('@')
            && !s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\')))
}

/// Ett konto som går att skriva i filen.
pub(crate) fn account_ok(a: &PppoeAccount) -> bool {
    crate::mail::account_ok(a.name.trim())
        && password_ok(&a.password)
        && (a.address.trim().is_empty() || a.address.trim().parse::<Ipv4Addr>().is_ok())
}

/// Poolen som (första adressen, antal), när den går att använda.
pub fn pool(s: &PppoeServer) -> Option<(Ipv4Addr, u16)> {
    let first: Ipv4Addr = s.pool_start.trim().parse().ok()?;
    let n = s.pool_size;
    ((1..=MAX_POOL).contains(&n) && u32::from(first.octets()[3]) + u32::from(n) <= 255).then_some((first, n))
}

fn in_pool(a: Ipv4Addr, pool: (Ipv4Addr, u16)) -> bool {
    let first = u32::from(pool.0);
    (first..first + u32::from(pool.1)).contains(&u32::from(a))
}

/// Leverantörssidan, om noden kan köra den.
pub fn server(n: &Node) -> Option<&PppoeServer> {
    let s = n.ns.pppoe_server.as_ref()?;
    let local = s.local.trim().parse::<Ipv4Addr>().ok()?;
    let pool = pool(s)?;
    (n.creates_netns() && iface_name_ok(s.iface.trim()) && !in_pool(local, pool)).then_some(s)
}

/// Kundsidan, om noden kan köra den.
pub fn client(n: &Node) -> Option<&PppoeClient> {
    let c = n.ns.pppoe.as_ref()?;
    (n.creates_netns()
        && iface_name_ok(c.iface.trim())
        && crate::mail::account_ok(c.username.trim())
        && password_ok(&c.password))
    .then_some(c)
}

/// Kör noden något av PPPoE?
pub fn enabled(n: &Node) -> bool {
    server(n).is_some() || client(n).is_some()
}

/// Katalogen för noden.
pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Katalogen för en sida (`client` eller `server`).
pub fn side_dir(node: &str, side: &str) -> String {
    format!("{RUN_DIR}/{node}/{side}")
}

/// Är `d` en nods katalog? Används av `allow`.
pub fn node_dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| iface_name_ok(node) && node != "." && node != "..")
}

/// Är `d` en sidas katalog (`RUN_DIR/<nod>/client` eller `.../server`)?
pub fn dir_ok(d: &str) -> bool {
    d.rsplit_once('/')
        .is_some_and(|(node, side)| matches!(side, "client" | "server") && node_dir_ok(node))
}

/// Filerna `setup_script` får skriva.
pub fn file_ok(name: &str) -> bool {
    matches!(name, "options" | "etc/options" | "etc/chap-secrets")
}

/// `chap-secrets` hos leverantören.
pub fn server_secrets(s: &PppoeServer) -> String {
    let mut out = String::from("# Nätlabb: konton. Klient, server, lösenord, adress.\n");
    for a in s.accounts.iter().filter(|a| account_ok(a)) {
        let addr = a.address.trim();
        let addr = if addr.is_empty() { "*" } else { addr };
        out.push_str(&format!(
            "\"{}\" {AC_NAME} \"{}\" {addr}\n",
            a.name.trim(),
            password(&a.password)
        ));
    }
    out
}

/// `chap-secrets` hos kunden.
pub fn client_secrets(c: &PppoeClient) -> String {
    format!(
        "# Nätlabb: inloggningen.\n\"{}\" * \"{}\" *\n",
        c.username.trim(),
        password(&c.password)
    )
}

/// Inställningar som båda sidorna delar.
const COMMON: &str = "lcp-echo-interval 5\nlcp-echo-failure 3\nmtu 1492\nmru 1492\nnoccp\nnodeflate\n\
                      nobsdcomp\nnoipv6\n";

/// `pppd`-inställningarna för sessionerna hos leverantören.
pub fn server_options(dir: &str) -> String {
    format!(
        "# Nätlabb: PPPoE-leverantören.\nname {AC_NAME}\nauth\nrequire-chap\nnodefaultroute\nnoproxyarp\n\
         hide-password\n{COMMON}logfile {dir}/session.log\n"
    )
}

/// `pppd`-inställningarna för kunden.
pub fn client_options(c: &PppoeClient) -> String {
    format!(
        "# Nätlabb: PPPoE-kunden.\nplugin rp-pppoe.so\nnic-{}\nuser \"{}\"\nnoauth\nnodetach\npersist\n\
         maxfail 0\nholdoff 3\nnoipdefault\ndefaultroute\nreplacedefaultroute\nhide-password\n{COMMON}",
        c.iface.trim(),
        c.username.trim()
    )
}

/// Skriptet som skriver en sidas filer: `$1` är katalogen, sedan par av namn
/// och base64-kodat innehåll. Bara root får läsa dem.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver PPPoE-filerna för en nod.
set -e
d="$1"
shift
mkdir -p "$d/etc"
chmod 700 "$d" "$d/etc"
umask 077
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/$1"
    chmod 600 "$d/$1"
    shift 2
done
"#
}

/// Början på båda startskripten: en egen mountnamnrymd där `/etc/ppp` och
/// `/run` är nodens egna. `$1` i det inre skriptet är nodens katalog.
macro_rules! isolate {
    () => {
        r#"cd "$1"
mount --no-canonicalize --bind etc /etc/ppp
if [ -f /root/.ppprc ]; then mount --no-canonicalize --bind etc/options /root/.ppprc; fi
mount -t tmpfs -o mode=755,nosuid,nodev natlabb /run
mkdir -p /run/pppd /run/lock "$1"
mount --no-canonicalize --bind . "$1"
cd "$1"
"#
    };
}

/// Startar `pppoe-server` i nodens namnrymd: `$1` katalogen, `$2` gränssnittet,
/// `$3` lokal adress, `$4` poolens första adress, `$5` antalet.
pub fn server_script() -> &'static str {
    concat!(
        r#"#!/bin/sh
# Nätlabb: startar PPPoE-leverantören (pppoe-server).
d="$1"
if ! command -v pppoe-server >/dev/null 2>&1; then
    echo "Nätlabb: pppoe-server är inte installerat (paketet pppoe)" | tee -a "$d/server.log" >&2
    exit 0
fi
modprobe -q pppoe 2>/dev/null || true
: > "$d/server.log"
: > "$d/session.log"
rm -f "$d/pid"
unshare -m --propagation private sh -c '
set -e
"#,
        isolate!(),
        r#"echo $$ > pid
exec pppoe-server -F -k -I "$2" -L "$3" -R "$4" -N "$5" -C natlabb -O "$1/options" -q "$(command -v pppd)"
' natlabb-pppoe-ac "$d" "$2" "$3" "$4" "$5" </dev/null >>"$d/server.log" 2>&1 &
i=0
while [ ! -s "$d/pid" ]; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || break
    sleep 0.1
done
sleep 0.5
if ! pkill -0 -F "$d/pid" 2>/dev/null; then
    echo "Nätlabb: pppoe-server startade inte" >&2
    tail -n 20 "$d/server.log" >&2
    exit 1
fi
"#
    )
}

/// Startar `pppd` mot leverantören i nodens namnrymd: `$1` är katalogen.
/// Loggraderna får klockslag, så att liveinfon kan räkna upptiden.
pub fn client_script() -> &'static str {
    concat!(
        r#"#!/bin/sh
# Nätlabb: ringer upp PPPoE (pppd).
d="$1"
if ! command -v pppd >/dev/null 2>&1; then
    echo "Nätlabb: pppd är inte installerat (paketet ppp)" | tee -a "$d/client.log" >&2
    exit 0
fi
modprobe -q pppoe 2>/dev/null || true
: > "$d/client.log"
rm -f "$d/pid" "$d/fifo"
mkfifo -m 600 "$d/fifo"
unshare -m --propagation private sh -c '
set -e
"#,
        isolate!(),
        r#"while IFS= read -r line; do echo "$(date +%s) $line"; done < fifo >> client.log &
echo $$ > pid
exec pppd file "$1/options" > fifo 2>&1
' natlabb-pppoe-up "$d" </dev/null >>"$d/client.log" 2>&1 &
i=0
while [ ! -s "$d/pid" ]; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || break
    sleep 0.1
done
sleep 0.5
if ! pkill -0 -F "$d/pid" 2>/dev/null; then
    echo "Nätlabb: pppd startade inte" >&2
    tail -n 20 "$d/client.log" >&2
    exit 1
fi
"#
    )
}

/// Stoppar en sidas program: `$1` är katalogen. Leverantörens sessioner är egna
/// `pppd`-processer, som hittas på att de har `$1/options` på kommandoraden.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar PPPoE på en nod.
d="$1"
ours() {
    # Hakparentesen gör att grep inte hittar sig själv.
    for f in $(grep -lzx -- "$d/option[s]" /proc/[0-9]*/cmdline 2>/dev/null); do
        p=${f#/proc/}
        echo "${p%/cmdline}"
    done
}
# Zombier har tom kommandorad och räknas inte.
alive() {
    [ -n "$(ours)" ]
}
send() {
    [ -s "$d/pid" ] && pkill "-$1" -F "$d/pid" 2>/dev/null
    for p in $(ours); do
        kill "-$1" "$p" 2>/dev/null
    done
}
send TERM
i=0
while alive && [ "$i" -lt 100 ]; do
    i=$((i + 1))
    sleep 0.1
done
alive && send KILL
exit 0
"#
}

/// Läser tillståndet (i nodens namnrymd): `$1` är katalogen, `$2` loggen.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser PPPoE-tillståndet.
d="$1"
if [ -s "$d/pid" ] && pkill -0 -F "$d/pid" 2>/dev/null; then echo kör; else echo stoppad; fi
date +%s
ip -o -4 addr show 2>/dev/null | grep -E '^[0-9]+: ppp[0-9]+ ' || true
echo "--- logg ---"
tail -n 40 "$d/$2" 2>/dev/null || true
"#
}

fn script_argv(script: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["sh", "-c", script, name].map(String::from).to_vec();
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

fn files_argv(dir: &str, files: &[(&str, String)]) -> Vec<String> {
    let mut v = script_argv(setup_script(), SETUP_NAME, &[dir]);
    for (name, content) in files {
        v.push(name.to_string());
        v.push(base64(content));
    }
    v
}

/// argv (utan `ip netns exec`) som skriver leverantörens filer. Tom = ingen.
pub fn server_setup_argv(n: &Node) -> Vec<String> {
    let Some(s) = server(n) else {
        return Vec::new();
    };
    let dir = side_dir(&n.name, "server");
    files_argv(
        &dir,
        &[
            ("options", server_options(&dir)),
            ("etc/options", "# Nätlabb: tom.\n".to_string()),
            ("etc/chap-secrets", server_secrets(s)),
        ],
    )
}

/// argv (utan `ip netns exec`) som skriver kundens filer. Tom = ingen.
pub fn client_setup_argv(n: &Node) -> Vec<String> {
    let Some(c) = client(n) else {
        return Vec::new();
    };
    files_argv(
        &side_dir(&n.name, "client"),
        &[
            ("options", client_options(c)),
            ("etc/options", "# Nätlabb: tom.\n".to_string()),
            ("etc/chap-secrets", client_secrets(c)),
        ],
    )
}

/// argv som startar leverantören (körs i nodens namnrymd). Tom = ingen.
pub fn server_argv(n: &Node) -> Vec<String> {
    let Some((s, (first, count))) = server(n).and_then(|s| Some((s, pool(s)?))) else {
        return Vec::new();
    };
    script_argv(
        server_script(),
        SERVER_NAME,
        &[
            &side_dir(&n.name, "server"),
            s.iface.trim(),
            s.local.trim(),
            &first.to_string(),
            &count.to_string(),
        ],
    )
}

/// argv som startar kunden (körs i nodens namnrymd). Tom = ingen.
pub fn client_argv(n: &Node) -> Vec<String> {
    if client(n).is_none() {
        return Vec::new();
    }
    script_argv(client_script(), CLIENT_NAME, &[&side_dir(&n.name, "client")])
}

/// argv som stoppar en sida.
pub fn stop_argv(node: &str, side: &str) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, &[&side_dir(node, side)])
}

/// Kundrouterns nftables-tabell: NAT ut genom `ppp0` och MSS-klämning. Tom när
/// noden inte ringer upp. Klämningen sänker bara, den höjer aldrig.
pub fn nft_script(n: &Node) -> String {
    let Some(c) = client(n) else {
        return String::new();
    };
    let nat = if c.no_nat {
        String::new()
    } else {
        format!(
            "  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    \
             oifname \"{PPP_IFACE}\" masquerade\n  }}\n"
        )
    };
    format!(
        "table ip {TABLE} {{\n{nat}  chain forward {{\n    type filter hook forward priority mangle; policy accept;\n    \
         oifname \"{PPP_IFACE}\" tcp flags syn tcp option maxseg size set {MSS}\n    \
         iifname \"{PPP_IFACE}\" tcp flags syn tcp option maxseg size set {MSS}\n  }}\n}}\n"
    )
}

/// argv som läser tillståndet (körs i nodens namnrymd).
pub fn show_argv(node: &str, side: &str) -> Vec<String> {
    let log = if side == "client" {
        "client.log"
    } else {
        "session.log"
    };
    let mut a: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
    a.extend(script_argv(
        show_script(),
        SHOW_NAME,
        &[&side_dir(node, side), log],
    ));
    a
}

/// Raden för förhandsgranskningen.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == client_script() => {
            Some(format!("startar PPPoE-uppringningen på {ns}"))
        }
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == server_script() => {
            Some(format!("startar PPPoE-leverantören på {ns}"))
        }
        _ => None,
    }
}

/// Sessionens läge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connected,
    Connecting,
    /// Leverantören nekade inloggningen.
    Refused,
    Stopped,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Connected => "ansluten",
            State::Connecting => "kopplar upp",
            State::Refused => "inloggningen nekades",
            State::Stopped => "stoppad",
        }
    }
}

/// En session: gränssnittet, den egna adressen och motpartens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub iface: String,
    pub local: String,
    pub peer: String,
}

/// Utskriften från [`show_script`] tolkad.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub running: bool,
    pub sessions: Vec<Session>,
    /// Sekunder sedan kundens session kom upp.
    pub uptime: Option<u64>,
    /// Kundens läge; leverantören är `Connected` när den har sessioner.
    pub state: State,
    pub log: Vec<String>,
}

/// En rad ur `ip -o -4 addr show`: `3: ppp0    inet 10.64.0.100 peer 10.64.0.1/32 ...`.
fn session(line: &str) -> Option<Session> {
    let mut w = line.split_whitespace().skip(1);
    let iface = w.next()?.to_string();
    (w.next()? == "inet").then_some(())?;
    let local = w.next()?.split('/').next()?.to_string();
    let peer = match w.next() {
        Some("peer") => w.next()?.split('/').next()?.to_string(),
        _ => String::new(),
    };
    Some(Session { iface, local, peer })
}

/// Tolkar [`show_script`]s utskrift.
pub fn parse_status(out: &str) -> Status {
    let mut lines = out.lines();
    let running = lines.next().is_some_and(|l| l.trim() == "kör");
    let now: Option<u64> = lines.next().and_then(|l| l.trim().parse().ok());
    let mut sessions = Vec::new();
    for l in lines.by_ref() {
        if l == "--- logg ---" {
            break;
        }
        sessions.extend(session(l));
    }
    let log: Vec<String> = lines.map(String::from).collect();
    // Klockslaget för senaste adressen.
    let since: Option<u64> = log
        .iter()
        .rev()
        .find(|l| l.contains("local  IP address"))
        .and_then(|l| l.split_whitespace().next()?.parse().ok());
    let refused = log
        .iter()
        .rev()
        .find_map(|l| {
            if l.contains("authentication failed") || l.contains("failed CHAP authentication") {
                Some(true)
            } else {
                l.contains("authentication succeeded").then_some(false)
            }
        })
        .unwrap_or(false);
    let state = if !running {
        State::Stopped
    } else if !sessions.is_empty() {
        State::Connected
    } else if refused {
        State::Refused
    } else {
        State::Connecting
    };
    let uptime = match (state, now, since) {
        (State::Connected, Some(now), Some(since)) => Some(now.saturating_sub(since)),
        _ => None,
    };
    Status {
        running,
        sessions,
        uptime,
        state,
        log,
    }
}

/// `3 h 2 min`, `2 min 5 s` eller `5 s`.
pub fn uptime_text(secs: u64) -> String {
    match (secs / 3600, secs % 3600 / 60, secs % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, s) => format!("{m} min {s} s"),
        (h, m, _) => format!("{h} h {m} min"),
    }
}

/// Är programmen installerade?
pub fn installed_client() -> bool {
    std::path::Path::new("/usr/sbin/pppd").is_file()
}

pub fn installed_server() -> bool {
    std::path::Path::new("/usr/sbin/pppoe-server").is_file()
}

/// Kabelgränssnitten (och VLAN-subgränssnitten) på noden.
fn iface_names(t: &Topology, n: &Node) -> Vec<String> {
    interfaces(t, n).into_iter().map(|(i, _)| i).collect()
}

/// Varningarna om PPPoE. Lösenord nämns aldrig.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    let users: Vec<&str> = t
        .nodes
        .iter()
        .filter_map(|n| n.ns.pppoe_server.as_ref())
        .flat_map(|s| s.accounts.iter().map(|a| a.name.trim()))
        .collect();
    for n in &t.nodes {
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        let has = n.ns.pppoe.is_some() || n.ns.pppoe_server.is_some();
        if has && (!n.creates_netns() || matches!(n.kind, NodeKind::Vm | NodeKind::Container)) {
            warn(format!(
                "PPPoE kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        let ifaces = if has { iface_names(t, n) } else { Vec::new() };
        if let Some(c) = &n.ns.pppoe {
            if !installed_client() {
                warn(format!(
                    "pppd är inte installerat, så {name} ringer inte upp. Installera paketet ppp."
                ));
            }
            let i = c.iface.trim();
            if !ifaces.iter().any(|x| x == i) {
                warn(format!("PPPoE i {name}: gränssnittet \"{i}\" finns inte."));
            }
            if !crate::mail::account_ok(c.username.trim()) {
                warn(format!(
                    "PPPoE i {name}: användarnamnet får ha a-z, 0-9, punkt, bindestreck och understreck."
                ));
            } else if !password_ok(&c.password) {
                warn(format!(
                    "PPPoE i {name}: lösenordet får inte börja med @ eller ha citattecken eller bakstreck."
                ));
            } else if !users.is_empty() && !users.contains(&c.username.trim()) {
                warn(format!(
                    "PPPoE i {name}: ingen leverantör i ritningen har kontot {}.",
                    c.username.trim()
                ));
            }
            let addressed = interfaces(t, n).iter().any(|(x, a)| x == i && !a.is_empty())
                || t.links_of(n.id).any(|l| {
                    l.ends_for(n.id).is_some_and(|(me, peer)| {
                        me.iface.dhcp && t.placement(me, peer).is_some_and(|p| p.ifname == i)
                    })
                });
            if addressed {
                warn(format!(
                    "PPPoE i {name}: {i} ska inte ha någon egen adress, den får adressen på {PPP_IFACE}."
                ));
            }
            if !n.ns.gateway.trim().is_empty() {
                warn(format!(
                    "PPPoE i {name}: ta bort standardgatewayn, den kommer från leverantören."
                ));
            }
            if n.ns.nat_iface.trim() == i && !i.is_empty() {
                warn(format!(
                    "PPPoE i {name}: NAT på {i} gör ingenting. PPPoE maskerar redan ut genom {PPP_IFACE}."
                ));
            }
        }
        if let Some(s) = &n.ns.pppoe_server {
            if !installed_server() {
                warn(format!(
                    "pppoe-server är inte installerat, så PPPoE-leverantören i {name} startas inte. Installera paketet pppoe."
                ));
            }
            let i = s.iface.trim();
            if !ifaces.iter().any(|x| x == i) {
                warn(format!(
                    "PPPoE-leverantören i {name}: gränssnittet \"{i}\" finns inte."
                ));
            }
            if n.ns.pppoe.as_ref().is_some_and(|c| c.iface.trim() == i) {
                warn(format!("{name} kan inte både ringa upp och ta emot på {i}."));
            }
            if !n.ns.forwarding {
                warn(format!(
                    "{name} är PPPoE-leverantör men vidarebefordrar inte trafik. Slå på vidarebefordran."
                ));
            }
            let local = s.local.trim().parse::<Ipv4Addr>();
            let pool = pool(s);
            match (&local, pool) {
                (Err(_), _) => warn(format!(
                    "PPPoE-leverantören i {name} startas inte: \"{}\" är ingen IPv4-adress.",
                    s.local.trim()
                )),
                (_, None) => warn(format!(
                    "PPPoE-leverantören i {name} startas inte: poolen ska vara en IPv4-adress och 1 till {MAX_POOL} adresser inom samma /24."
                )),
                (Ok(l), Some(p)) if in_pool(*l, p) => warn(format!(
                    "PPPoE-leverantören i {name} startas inte: routerns adress ligger i poolen."
                )),
                _ => {}
            }
            if !s.accounts.iter().any(account_ok) {
                warn(format!(
                    "PPPoE-leverantören i {name} har inga användbara konton, så ingen kan logga in."
                ));
            }
            let mut names: Vec<&str> = Vec::new();
            let mut addrs: Vec<&str> = Vec::new();
            for a in &s.accounts {
                let user = a.name.trim();
                if !account_ok(a) {
                    warn(format!(
                        "PPPoE-leverantören i {name}: kontot \"{user}\" utelämnas (ogiltigt namn, lösenord eller adress)."
                    ));
                    continue;
                }
                if names.contains(&user) {
                    warn(format!(
                        "PPPoE-leverantören i {name} har kontot {user} två gånger."
                    ));
                }
                names.push(user);
                let fixed = a.address.trim();
                let Ok(ip) = fixed.parse::<Ipv4Addr>() else {
                    continue;
                };
                if addrs.contains(&fixed) {
                    warn(format!(
                        "PPPoE-leverantören i {name} ger {fixed} till två konton."
                    ));
                }
                addrs.push(fixed);
                if pool.is_some_and(|p| in_pool(ip, p)) || local == Ok(ip) {
                    warn(format!(
                        "PPPoE-leverantören i {name}: den fasta adressen {fixed} får inte ligga i poolen eller vara routerns."
                    ));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let isp = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let kund = t.add_node(NodeKind::Router, [100.0, 0.0]);
        t.add_link(isp, kund);
        t.node_mut(isp).unwrap().ns.pppoe_server = Some(PppoeServer {
            accounts: vec![
                PppoeAccount {
                    name: "anna".into(),
                    password: "Hemligt 1".into(),
                    address: "10.64.0.5".into(),
                },
                PppoeAccount {
                    name: "bo".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        t.node_mut(kund).unwrap().ns.pppoe = Some(PppoeClient {
            password: "Hemligt 1".into(),
            ..Default::default()
        });
        (t, isp, kund)
    }

    #[test]
    fn filerna_har_konton_och_isolerade_vagar() {
        let (t, isp, kund) = lab();
        let s = server(t.node(isp).unwrap()).unwrap();
        let secrets = server_secrets(s);
        assert!(
            secrets.contains("\"anna\" natlabb \"Hemligt 1\" 10.64.0.5\n"),
            "{secrets}"
        );
        assert!(secrets.contains("\"bo\" natlabb \"natlabb\" *\n"), "{secrets}");
        let c = client(t.node(kund).unwrap()).unwrap();
        assert!(client_secrets(c).contains("\"anna\" * \"Hemligt 1\" *"));
        let o = client_options(c);
        assert!(o.contains("nic-eth0\n") && o.contains("mtu 1492\n") && o.contains("defaultroute\n"));
        assert!(!o.contains("Hemligt") && !o.contains("password "));
        for script in [server_script(), client_script()] {
            assert!(script.contains("/etc/ppp") && script.contains("unshare -m"));
        }
    }

    #[test]
    fn losenordet_finns_bara_base64_i_filskriptet() {
        let (t, _, kund) = lab();
        let n = t.node(kund).unwrap();
        for argv in [client_setup_argv(n), client_argv(n)] {
            assert!(!argv.iter().any(|a| a.contains("Hemligt 1")));
        }
        let line = crate::plan::cmd_line(&client_setup_argv(n));
        assert!(line.ends_with("'<dolt>'") && !line.contains("SGVt"), "{line}");
    }

    #[test]
    fn nft_klammer_mss_och_maskerar() {
        let (mut t, _, kund) = lab();
        let s = nft_script(t.node(kund).unwrap());
        assert!(s.contains("oifname \"ppp0\" masquerade") && s.contains("maxseg size set 1452"));
        t.node_mut(kund).unwrap().ns.pppoe.as_mut().unwrap().no_nat = true;
        let s = nft_script(t.node(kund).unwrap());
        assert!(!s.contains("masquerade") && s.contains("maxseg"));
    }

    #[test]
    fn varningar_utan_losenord() {
        let (mut t, isp, kund) = lab();
        assert!(!problems(&t).iter().any(|(_, m)| !m.contains("installerat")));
        {
            let n = t.node_mut(isp).unwrap();
            let s = n.ns.pppoe_server.as_mut().unwrap();
            s.accounts[1].address = "10.64.0.101".into();
            s.accounts.push(PppoeAccount {
                name: "cesar".into(),
                password: "Lös\"ord9".into(),
                ..Default::default()
            });
        }
        let c = t.node_mut(kund).unwrap().ns.pppoe.as_mut().unwrap();
        c.iface = "eth7".into();
        c.username = "david".into();
        let all: Vec<String> = problems(&t).into_iter().map(|p| p.1).collect();
        let all = all.join("\n");
        for word in ["eth7", "david", "i poolen", "cesar"] {
            assert!(all.contains(word), "{word}: {all}");
        }
        assert!(!all.contains("Lös") && !all.contains("Hemligt"));
    }

    #[test]
    fn felaktiga_varden_startar_ingenting() {
        let (mut t, isp, kund) = lab();
        t.node_mut(isp)
            .unwrap()
            .ns
            .pppoe_server
            .as_mut()
            .unwrap()
            .pool_start = "10.64.0.250".into();
        assert!(server(t.node(isp).unwrap()).is_none());
        for bad in ["@/etc/shadow", "a\"b", "a\\b", "rad\nrad"] {
            t.node_mut(kund).unwrap().ns.pppoe.as_mut().unwrap().password = bad.into();
            assert!(client(t.node(kund).unwrap()).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn tillstandet_tolkas() {
        let out = "kör\n1000\n4: ppp0    inet 10.64.0.5 peer 10.64.0.1/32 scope global ppp0\\ valid_lft forever\n\
                   --- logg ---\n940 CHAP authentication succeeded\n950 local  IP address 10.64.0.5\n";
        let s = parse_status(out);
        assert_eq!(s.state, State::Connected);
        assert_eq!(s.uptime, Some(50));
        assert_eq!(s.sessions[0].local, "10.64.0.5");
        assert_eq!(s.sessions[0].peer, "10.64.0.1");
        let s = parse_status("kör\n1000\n--- logg ---\n999 CHAP authentication failed: nej\n");
        assert_eq!(s.state, State::Refused);
        assert_eq!(parse_status("stoppad\n").state, State::Stopped);
        assert_eq!(uptime_text(3725), "1 h 2 min");
    }

    fn lines(p: &crate::plan::Plan) -> Vec<String> {
        p.cmds().map(|c| c.argv.join(" ")).collect()
    }

    fn pos(l: &[String], needle: &str) -> usize {
        l.iter()
            .position(|x| x.contains(needle))
            .unwrap_or_else(|| panic!("{needle} saknas i {l:#?}"))
    }

    #[test]
    fn planen_startar_och_stoppar_och_alla_kommandon_tillats() {
        let (mut t, _, kund) = lab();
        let opts = crate::plan::PlanOptions::default();
        let up = crate::plan::build_plan(&t, &opts);
        for c in up.cmds().chain(crate::plan::teardown_plan(&t).cmds()) {
            crate::allow::check(&c.argv)
                .unwrap_or_else(|e| panic!("{e}: {}", crate::plan::cmd_line(&c.argv)));
        }
        let l = lines(&up);
        assert!(
            pos(&l, "natlabb-pppoe-server /run/natlabb/pppoe/r1/server")
                < pos(&l, "natlabb-pppoe-client /run")
        );
        let down = lines(&crate::plan::teardown_plan(&t));
        assert!(pos(&down, "natlabb-pppoe-stop /run/natlabb/pppoe/r2/client") < pos(&down, "ip netns del"));
        // Ett nytt lösenord startar bara om PPPoE på kunden.
        let old = t.clone();
        t.node_mut(kund).unwrap().ns.pppoe.as_mut().unwrap().password = "nytt".into();
        let d = crate::plan::diff_plan(&old, &t, &opts);
        for c in d.cmds() {
            crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{e}"));
        }
        let d = lines(&d);
        assert!(
            pos(&d, "natlabb-pppoe-stop /run/natlabb/pppoe/r2/client") < pos(&d, "natlabb-pppoe-client /run")
        );
        assert!(
            !d.iter()
                .any(|x| x.contains("ip netns del") || x.contains("pppoe/r1/")),
            "{d:#?}"
        );
    }

    #[test]
    fn andra_skript_och_sokvagar_nekas() {
        let (t, _, kund) = lab();
        let n = t.node(kund).unwrap();
        let mut ns: Vec<String> = ["ip", "netns", "exec", "r2"].map(String::from).to_vec();
        ns.extend(client_argv(n));
        assert!(crate::allow::check(&ns).is_ok());
        // Startskriptet får inte köras på datorn själv eller utanför mappen.
        assert!(crate::allow::check(&client_argv(n)).is_err());
        for dir in [
            "/etc/ppp",
            "/run/natlabb/pppoe/../x/client",
            "/run/natlabb/pppoe/r2/annat",
        ] {
            let mut a = ns.clone();
            *a.last_mut().unwrap() = dir.into();
            assert!(crate::allow::check(&a).is_err(), "{dir}");
        }
        let mut setup = client_setup_argv(n);
        let at = setup.iter().position(|a| a == "etc/chap-secrets").unwrap();
        setup[at] = "../../etc/passwd".into();
        assert!(crate::allow::check(&setup).is_err());
    }
}
