//! MACsec (IEEE 802.1AE): krypterade kablar mellan switchar, routrar och datorer.
//!
//! En kabel med [`Macsec`] byggs som ett vanligt veth-par, men ändarna får
//! namnen `nlms<länk>a` och `nlms<länk>b`. Ovanpå varje ände läggs en
//! `macsec`-enhet med **portens** namn, så att adresser, VLAN, bryggor, FRR,
//! access-listor, kabelegenskaper och fångst på porten fungerar som förut. Det
//! som går på veth-änden ("kabeln") är krypterat.
//!
//! - **GCM-AES-128**: nycklarna förhandlas med MKA av `wpa_supplicant`
//!   (drivrutinen `macsec_linux`), som tar över den färdiga enheten. Den stänger
//!   porten när motparten försvinner. En liten vakt lägger då tillbaka statiska
//!   rutter när porten öppnas igen.
//! - **GCM-AES-256**: Ubuntus `wpa_supplicant` (2.10) kan bara dela ut 128-bitars
//!   nycklar, så här räknas fasta nycklar fram ur CAK och CKN och läggs in med
//!   `ip macsec`. Nycklarna byts inte under körning.
//!
//! Länkens porttak är 32 byte mindre än kabelns, så veth-ändarna får porten
//! plus 32. En switchport behåller 1500, en routerport får 1468.

use serde::{Deserialize, Serialize};

use crate::model::{Iface, Link, LinkId, Node, NodeId, NodeKind, Topology};

pub const RUN_DIR: &str = "/run/natlabb/macsec";
/// Prefixet för veth-ändarna under `macsec`-enheterna.
pub const UNDER_PREFIX: &str = "nlms";
/// MACsec lägger till 32 byte på varje ram.
pub const OVERHEAD: u32 = 32;
/// Portens MTU på en routerport (1500 minus [`OVERHEAD`]).
pub const L3_MTU: u32 = 1468;

pub const SETUP_NAME: &str = "natlabb-macsec-setup";
pub const START_NAME: &str = "natlabb-macsec-start";
pub const APPLY_NAME: &str = "natlabb-macsec-sa";
pub const WAIT_NAME: &str = "natlabb-macsec-wait";
pub const STOP_NAME: &str = "natlabb-macsec-stop";
pub const SHOW_NAME: &str = "natlabb-macsec-show";

/// CAK när fältet är tomt (32 hexsiffror).
pub const DEFAULT_CAK: &str = "6e61746c6162622d6d61637365632d31";
/// CKN när fältet är tomt.
pub const DEFAULT_CKN: &str = "4e41544c4142";
/// Så många sekunder väntar bygget på att MKA ska bli klar.
const WAIT_SECS: u32 = 20;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Cipher {
    #[default]
    #[serde(rename = "gcm-aes-128")]
    Aes128,
    #[serde(rename = "gcm-aes-256")]
    Aes256,
}

impl Cipher {
    pub const ALL: [Cipher; 2] = [Cipher::Aes128, Cipher::Aes256];

    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes128 => "gcm-aes-128",
            Cipher::Aes256 => "gcm-aes-256",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Cipher::Aes128 => "GCM-AES-128",
            Cipher::Aes256 => "GCM-AES-256",
        }
    }

    /// Förhandlas nycklarna med MKA? Annars fasta nycklar.
    pub fn mka(self) -> bool {
        self == Cipher::Aes128
    }
}

/// Kabelns inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Macsec {
    /// Nyckelns namn (CKN), 2 till 64 hexsiffror i par. Tomt = [`DEFAULT_CKN`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ckn: String,
    /// Den hemliga nyckeln (CAK), 32 eller 64 hexsiffror. Tomt = [`DEFAULT_CAK`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cak: String,
    /// En annan CAK i den andra änden (för felsökning). Tomt = samma.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cak_b: String,
    /// Kryptera. Falskt = ramarna bara signeras.
    #[serde(skip_serializing_if = "is_true")]
    pub encrypt: bool,
    pub cipher: Cipher,
    /// Replay-skydd.
    #[serde(skip_serializing_if = "is_true")]
    pub replay: bool,
    /// Så många ramar i oordning släpps igenom.
    #[serde(skip_serializing_if = "is_zero")]
    pub window: u32,
}

fn is_true(b: &bool) -> bool {
    *b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Default for Macsec {
    fn default() -> Self {
        Macsec {
            ckn: String::new(),
            cak: String::new(),
            cak_b: String::new(),
            encrypt: true,
            cipher: Cipher::Aes128,
            replay: true,
            window: 0,
        }
    }
}

fn hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn cak_ok(s: &str) -> bool {
    matches!(s.len(), 32 | 64) && hex(s)
}

pub fn ckn_ok(s: &str) -> bool {
    (2..=64).contains(&s.len()) && s.len().is_multiple_of(2) && hex(s)
}

impl Macsec {
    /// CAK för änden (`a` = kabelns första ände).
    pub fn key(&self, a: bool) -> String {
        let k = if !a && !self.cak_b.trim().is_empty() {
            self.cak_b.trim()
        } else {
            self.cak.trim()
        };
        if cak_ok(k) {
            k.to_ascii_lowercase()
        } else {
            DEFAULT_CAK.into()
        }
    }

    pub fn name(&self) -> String {
        let k = self.ckn.trim();
        if ckn_ok(k) {
            k.to_ascii_lowercase()
        } else {
            DEFAULT_CKN.into()
        }
    }

    /// Har ändarna olika nycklar?
    pub fn mismatched(&self) -> bool {
        self.key(true) != self.key(false)
    }
}

/// En enhets nyckelkedjor och MKA-policyer (kommandoradens `key chain ...
/// macsec` och `mka policy`). Kabelns inställningar får en kopia när de
/// används på ett gränssnitt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Mka {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chains: Vec<KeyChain>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<Policy>,
}

impl Mka {
    pub fn is_empty(&self) -> bool {
        self.chains.is_empty() && self.policies.is_empty()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct KeyChain {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ckn: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cak: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub name: String,
    pub cipher: Cipher,
    pub encrypt: bool,
    pub replay: bool,
    pub window: u32,
}

impl Default for Policy {
    fn default() -> Self {
        let m = Macsec::default();
        Policy {
            name: String::new(),
            cipher: m.cipher,
            encrypt: m.encrypt,
            replay: m.replay,
            window: m.window,
        }
    }
}

impl Policy {
    pub fn matches(&self, m: &Macsec) -> bool {
        (self.cipher, self.encrypt, self.replay, self.window) == (m.cipher, m.encrypt, m.replay, m.window)
    }
}

/// Namn på en nyckelkedja eller policy.
pub fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Varför kabeln inte kan ha MACsec.
pub fn unsupported(t: &Topology, l: &Link) -> Option<&'static str> {
    if l.is_radio() {
        return Some("MACsec går inte på en trådlös länk.");
    }
    if l.bond.is_some() || l.mlag.is_some() {
        return Some("MACsec går inte på en kabel i ett länkaggregat.");
    }
    for ep in [&l.a, &l.b] {
        let Some(n) = t.node(ep.node) else {
            return Some("Kabeln saknar en ände.");
        };
        match n.kind {
            NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Switch | NodeKind::OvsSwitch => {}
            NodeKind::External => {
                return Some("MACsec går inte mot ett befintligt gränssnitt på datorn.");
            }
            NodeKind::Vm | NodeKind::Azure => {
                return Some("MACsec går inte mot en virtuell maskin.");
            }
            _ => return Some("MACsec går bara mellan datorer, routrar, värdar och switchar."),
        }
        if ep.iface.dot1x || ep.iface.eap.is_some() {
            return Some("MACsec går inte ihop med 802.1X på samma kabel.");
        }
    }
    if crate::machines::cross(t, l).is_some() {
        return Some("MACsec går inte på en kabel mellan två datorer i ett delat labb.");
    }
    None
}

/// Kabelns MACsec, om den går att bygga.
pub fn of<'a>(t: &Topology, l: &'a Link) -> Option<&'a Macsec> {
    l.macsec.as_ref().filter(|_| unsupported(t, l).is_none())
}

/// Har ritningen någon MACsec-kabel?
pub fn involved(t: &Topology) -> bool {
    t.links.iter().any(|l| of(t, l).is_some())
}

/// Veth-änden under `macsec`-enheten.
pub fn underlay(link: LinkId, a: bool) -> String {
    format!("{UNDER_PREFIX}{link}{}", if a { 'a' } else { 'b' })
}

/// Är `s` ett namn från [`underlay`]?
pub fn underlay_ok(s: &str) -> bool {
    s.strip_prefix(UNDER_PREFIX)
        .and_then(|r| r.strip_suffix(['a', 'b']))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub fn end_dir(link: LinkId, a: bool) -> String {
    format!("{RUN_DIR}/l{link}{}", if a { 'a' } else { 'b' })
}

/// Är `d` en katalog från [`end_dir`]?
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix("/l"))
        .and_then(|r| r.strip_suffix(['a', 'b']))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Är änden en port i en brygga (och behåller då 1500 i MTU)?
fn bridged(n: &Node, i: &Iface) -> bool {
    n.kind.is_switch() || (n.kind == NodeKind::Host && i.bridged)
}

/// Portens MTU: den inställda, annars 1500 på en bryggport och 1468 i övrigt.
pub fn port_mtu(n: &Node, i: &Iface) -> u32 {
    i.mtu.unwrap_or(if bridged(n, i) { 1500 } else { L3_MTU })
}

/// Veth-ändarnas MTU: den större porten plus MACsec-huvudet.
pub fn underlay_mtu(t: &Topology, l: &Link) -> u32 {
    [&l.a, &l.b]
        .iter()
        .filter_map(|e| Some(port_mtu(t.node(e.node)?, &e.iface)))
        .max()
        .unwrap_or(1500)
        .saturating_add(OVERHEAD)
        .min(65535)
}

/// Kabelns MAC-adress i en ände: den fasta, annars räknad ur länkens nummer när
/// nycklarna är fasta (motparten måste känna till den).
pub fn mac(t: &Topology, l: &Link, a: bool) -> Option<String> {
    let ep = if a { &l.a } else { &l.b };
    let fixed = t
        .node(ep.node)
        .filter(|n| matches!(n.kind, NodeKind::Pc | NodeKind::Router))
        .and_then(|_| crate::nac::fixed_mac(&ep.iface.mac));
    if fixed.is_some() {
        return fixed;
    }
    (!l.macsec.as_ref()?.cipher.mka()).then(|| {
        let [_, _, hi, lo] = l.id.to_be_bytes();
        format!("02:4d:53:{hi:02x}:{lo:02x}:{:02x}", if a { 1 } else { 2 })
    })
}

/// De fasta nycklarna (64 hexsiffror) för ramar från ände a och från ände b,
/// räknade ur en ändes CAK.
fn sak(cak: &str, ckn: &str, from_a: bool) -> String {
    let text = format!("natlabb-macsec:{cak}:{ckn}:{}", if from_a { 'a' } else { 'b' });
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `wpa_supplicant`-konfigurationen för en ände.
pub fn conf(dir: &str, m: &Macsec, a: bool) -> String {
    conf_from(dir, !m.encrypt, m.replay, m.window, &m.key(a), &m.name())
}

fn conf_from(dir: &str, integ_only: bool, replay: bool, window: u32, cak: &str, ckn: &str) -> String {
    format!(
        "# Nätlabb: MACsec (MKA).\n\
         ctrl_interface={dir}/ctrl\n\
         eapol_version=3\n\
         ap_scan=0\n\
         fast_reauth=1\n\
         network={{\n\
         \x20 key_mgmt=NONE\n\
         \x20 eapol_flags=0\n\
         \x20 macsec_policy=1\n\
         \x20 macsec_integ_only={}\n\
         \x20 macsec_replay_protect={}\n\
         \x20 macsec_replay_window={window}\n\
         \x20 macsec_port=1\n\
         \x20 mka_cak={cak}\n\
         \x20 mka_ckn={ckn}\n\
         }}\n",
        u8::from(integ_only),
        u8::from(replay)
    )
}

/// Raderna till `ip -batch` för de fasta nycklarna i en ände. `peer` är
/// motpartens MAC-adress.
pub fn batch(dev: &str, m: &Macsec, a: bool, peer: &str) -> String {
    let (cak, ckn) = (m.key(a), m.name());
    batch_from(dev, peer, &sak(&cak, &ckn, a), &sak(&cak, &ckn, !a))
}

fn batch_from(dev: &str, peer: &str, tx: &str, rx: &str) -> String {
    format!(
        "macsec add {dev} tx sa 0 pn 1 on key 01 {tx}\n\
         macsec add {dev} rx port 1 address {peer}\n\
         macsec add {dev} rx port 1 address {peer} sa 0 pn 1 on key 02 {rx}\n"
    )
}

/// Är innehållet i filen `name` i `dir` exakt av planens form?
pub fn content_ok(dir: &str, name: &str, base64: &str) -> bool {
    let Some(text) = crate::services::unbase64(base64) else {
        return false;
    };
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(key))
            .unwrap_or_default()
            .to_string()
    };
    match name {
        "wpa.conf" => {
            let (cak, ckn) = (value("mka_cak="), value("mka_ckn="));
            let window = value("macsec_replay_window=").parse::<u32>();
            cak_ok(&cak)
                && ckn_ok(&ckn)
                && window.is_ok_and(|w| {
                    [false, true].iter().any(|integ| {
                        [false, true]
                            .iter()
                            .any(|r| conf_from(dir, *integ, *r, w, &cak, &ckn) == text)
                    })
                })
        }
        "sa.batch" => {
            let words: Vec<&str> = text.split_whitespace().collect();
            let (Some(dev), Some(tx), Some(peer), Some(rx)) =
                (words.get(2), words.get(11), words.get(19), words.last())
            else {
                return false;
            };
            crate::dot1x::iface_ok(dev)
                && mac_text_ok(peer)
                && [tx, rx].iter().all(|k| k.len() == 64 && hex(k))
                && batch_from(dev, peer, tx, rx) == text
        }
        _ => false,
    }
}

fn mac_text_ok(s: &str) -> bool {
    s.len() == 17 && s.split(':').all(|p| p.len() == 2 && hex(p))
}

pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en MACsec-ändes nycklar (bara root kan läsa).
set -e
mkdir -p "$1"
chmod 700 "$1"
umask 077
printf '%s' "$3" | base64 -d > "$1/$2"
chmod 600 "$1/$2"
"#
}

/// Startar MKA (i ändens namnrymd): `$1` katalogen, `$2` veth-änden.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar MKA för en MACsec-ände.
d="$1"
rm -f "$d/wpa.pid"
: > "$d/log"
if ! wpa_supplicant -B -D macsec_linux -i "$2" -c "$d/wpa.conf" -P "$d/wpa.pid" -f "$d/log" >>"$d/log" 2>&1; then
    echo "Nätlabb: wpa_supplicant startade inte för MACsec" >&2
    tail -n 20 "$d/log" >&2
    exit 1
fi
"#
}

/// Lägger in de fasta nycklarna: `$1` katalogen.
pub fn apply_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: lägger in MACsec-nycklarna ur en fil (de står aldrig i något argument).
set -e
ip -batch "$1/sa.batch"
"#
}

/// Väntar på MKA och öppnar porten: `$1` katalogen, `$2` veth-änden, `$3`
/// porten, `$4` sekunder, `$5` `watch` eller `nowatch`.
///
/// `wpa_supplicant` stänger porten när motparten inte svarar, och då försvinner
/// statiska rutter. Vakten minns dem medan porten är uppe och lägger tillbaka
/// dem när porten öppnas igen. `ip monitor` gör att även en kort stängning
/// märks. En osäker port som är uppe släpper inget igenom.
pub fn wait_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: väntar på MACsec och vaktar portens statiska rutter.
d="$1"
end=$(($(date +%s) + $4))
while [ "$(date +%s)" -lt "$end" ]; do
    wpa_cli -p "$d/ctrl" -s "$d" -i "$2" status 2>/dev/null | grep -q '^Secured=Yes' &&
        ip link show dev "$3" | grep -q '[<,]UP[,>]' && break
    sleep 0.2
done
ip link set dev "$3" up
[ "$5" = watch ] || exit 0
[ -s "$d/watch.pid" ] && pkill -0 -F "$d/watch.pid" 2>/dev/null && exit 0
rm -f "$d/watch.pid"
setsid sh -c '
d="$1"
dev="$2"
set -f
: > "$d/events"
ip -o monitor link >> "$d/events" 2>/dev/null &
echo $$ > "$d/watch.pid"
routes() {
    for f in -4 -6; do
        ip "$f" route show table all 2>/dev/null
    done | grep -E "^[^[:space:]].* dev $dev(\.[0-9]+)?( |\$)" |
        grep -vE "^(local|broadcast|multicast|anycast) | proto (kernel|ra|dhcp|ospf|bgp|rip|isis|zebra|nhrp|redirect|[0-9]+)" |
        sed "s/ linkdown//; s/ pref medium//"
}
up() {
    ip link show dev "$dev" 2>/dev/null | grep -q "[<,]UP[,>]"
}
saved=""
lost=0
while :; do
    now=$(routes)
    if grep " $dev[@:]" "$d/events" | grep -qvE "[<,]UP[,>]"; then
        lost=1
        : > "$d/events"
    fi
    if up; then
        if [ "$lost" = 1 ]; then
            printf "%s\n" "$saved" | while read -r r; do
                case "$r" in
                    "") ;;
                    *:*) ip -6 route add $r 2>/dev/null ;;
                    *) ip route add $r 2>/dev/null ;;
                esac
            done
            lost=0
        else
            saved="$now"
            printf "%s\n" "$saved" > "$d/routes"
        fi
    else
        lost=1
    fi
    sleep 1
done
' natlabb-macsec-watch "$d" "$3" </dev/null >/dev/null 2>&1 &
i=0
while [ ! -s "$d/watch.pid" ] && [ "$i" -lt 100 ]; do
    i=$((i + 1))
    sleep 0.05
done
"#
}

/// Stoppar MKA, och med `$2` = `all` även vakten.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar MACsec-ändens program.
d="$1"
if [ "$2" = all ] && [ -s "$d/watch.pid" ]; then
    w=$(cat "$d/watch.pid")
    case "$(tr '\0' ' ' < "/proc/$w/cmdline" 2>/dev/null)" in
        *natlabb-macsec-watch*) pkill -g "$w" ;;
    esac
    rm -f "$d/watch.pid"
fi
[ -s "$d/wpa.pid" ] || exit 0
pid=$(cat "$d/wpa.pid")
pkill -F "$d/wpa.pid" wpa_supplicant || exit 0
i=0
while [ -n "$(tr -d '\0' < "/proc/$pid/cmdline" 2>/dev/null)" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        pkill -9 -F "$d/wpa.pid" wpa_supplicant
        break
    fi
    sleep 0.1
done
exit 0
"#
}

/// Läser läget: `$1` katalogen, `$2` veth-änden, `$3` porten.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser en MACsec-ändes läge.
d="$1"
if [ -f "$d/sa.batch" ]; then
    echo fast
elif [ -s "$d/wpa.pid" ] && pkill -0 -F "$d/wpa.pid" 2>/dev/null; then
    echo mka
    wpa_cli -p "$d/ctrl" -s "$d" -i "$2" status 2>/dev/null
else
    echo stoppad
fi
echo "--- macsec ---"
ip -j -s macsec show "$3" 2>/dev/null || true
"#
}

fn script_argv(script: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["sh", "-c", script, name].map(String::from).to_vec();
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

pub fn setup_argv(dir: &str, file: &str, content: &str) -> Vec<String> {
    script_argv(
        setup_script(),
        SETUP_NAME,
        &[dir, file, &crate::services::base64(content)],
    )
}

pub fn start_argv(dir: &str, under: &str) -> Vec<String> {
    script_argv(start_script(), START_NAME, &[dir, under])
}

pub fn apply_argv(dir: &str) -> Vec<String> {
    script_argv(apply_script(), APPLY_NAME, &[dir])
}

pub fn wait_argv(dir: &str, under: &str, dev: &str, secs: u32, watch: bool) -> Vec<String> {
    script_argv(
        wait_script(),
        WAIT_NAME,
        &[
            dir,
            under,
            dev,
            &secs.to_string(),
            if watch { "watch" } else { "nowatch" },
        ],
    )
}

pub fn stop_argv(dir: &str, all: bool) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, &[dir, if all { "all" } else { "wpa" }])
}

pub fn show_argv(ns: Option<&str>, dir: &str, under: &str, dev: &str) -> Vec<String> {
    let mut a: Vec<String> = ns
        .map(|ns| ["ip", "netns", "exec", ns].map(String::from).to_vec())
        .unwrap_or_default();
    a.extend(script_argv(show_script(), SHOW_NAME, &[dir, under, dev]));
    a
}

/// En ände av en MACsec-kabel så som planen bygger den.
pub struct End {
    pub a: bool,
    pub node: NodeId,
    pub ns: Option<String>,
    /// Portens namn (`macsec`-enheten).
    pub dev: String,
    pub under: String,
    pub dir: String,
    pub up: bool,
    pub mtu: u32,
}

/// Båda ändarna av en kabel med MACsec.
pub fn ends(t: &Topology, l: &Link) -> Vec<End> {
    if of(t, l).is_none() {
        return Vec::new();
    }
    [(&l.a, &l.b, true), (&l.b, &l.a, false)]
        .into_iter()
        .filter_map(|(ep, peer, a)| {
            let p = t.placement(ep, peer)?;
            let n = t.node(ep.node)?;
            Some(End {
                a,
                node: ep.node,
                ns: p.ns,
                dev: p.ifname,
                under: underlay(l.id, a),
                dir: end_dir(l.id, a),
                up: ep.iface.up,
                mtu: port_mtu(n, &ep.iface),
            })
        })
        .collect()
}

/// Sekunder att vänta: bara när båda ändar är på och har samma nyckel.
pub fn wait_secs(m: &Macsec, ends: &[End]) -> u32 {
    if m.mismatched() || ends.iter().any(|e| !e.up) {
        0
    } else {
        WAIT_SECS
    }
}

/// Läget i en ände, ur [`show_script`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Status {
    /// `mka`, `fast` eller `stoppad`.
    pub mode: String,
    /// Säker kanal: MKA är klar, eller fasta nycklar finns.
    pub secured: bool,
    pub peers: u32,
    pub key_server: bool,
    pub ckn: String,
    pub sci: String,
    pub cipher: String,
    pub encrypt: bool,
    pub replay: bool,
    /// Krypterade eller signerade ramar som skickats.
    pub out_protected: u64,
    /// Ramar som godkänts.
    pub in_ok: u64,
    /// Ramar som kastats: fel nyckel, ingen MACsec-etikett, för gamla.
    pub in_dropped: u64,
    /// Motpartens kanaler (SCI).
    pub rx: Vec<String>,
}

pub fn parse_status(out: &str) -> Status {
    let mut s = Status::default();
    let (head, json) = out.split_once("--- macsec ---").unwrap_or((out, ""));
    let mut lines = head.lines();
    s.mode = lines.next().unwrap_or_default().trim().to_string();
    for line in lines {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "Secured" => s.secured = v == "Yes",
            "live_peers" => s.peers = v.parse().unwrap_or(0),
            "Is Key Server" => s.key_server = v == "Yes",
            "ckn" => s.ckn = v.to_string(),
            _ => {}
        }
    }
    let v: serde_json::Value = serde_json::from_str(json.trim()).unwrap_or_default();
    let Some(d) = v.get(0) else { return s };
    let n = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let text =
        |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    s.sci = text(d, "sci");
    s.cipher = text(d, "cipher_suite");
    s.encrypt = d.get("encrypt").and_then(|x| x.as_bool()).unwrap_or(false);
    s.replay = d.get("replay").and_then(|x| x.as_bool()).unwrap_or(false);
    s.out_protected = n(d, "OutPktsProtected") + n(d, "OutPktsEncrypted");
    s.in_dropped = n(d, "InPktsNoTag") + n(d, "InPktsBadTag") + n(d, "InPktsNoSCI");
    for sc in d.get("rx_sc").and_then(|x| x.as_array()).into_iter().flatten() {
        s.rx.push(text(sc, "sci"));
        s.in_ok += n(sc, "InPktsOK") + n(sc, "InPktsUnchecked");
        s.in_dropped += n(sc, "InPktsNotValid")
            + n(sc, "InPktsInvalid")
            + n(sc, "InPktsLate")
            + n(sc, "InPktsNotUsingSA");
    }
    if s.mode == "fast" {
        s.secured = !s.rx.is_empty();
        s.peers = s.rx.len() as u32;
    }
    s
}

/// Finns `wpa_supplicant`?
pub fn installed() -> bool {
    std::path::Path::new("/usr/sbin/wpa_supplicant").is_file()
}

/// Har kärnan modulen `macsec`?
pub fn module_available() -> bool {
    crate::netem::kernel_has("macsec")
}

/// Fel (`true`) och varningar om MACsec.
pub fn problems(t: &Topology, module: bool, programs: bool) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    for l in &t.links {
        let Some(m) = &l.macsec else { continue };
        let at = l.a.node;
        let names = format!(
            "{} - {}",
            t.node(l.a.node).map_or("?", |n| n.name.as_str()),
            t.node(l.b.node).map_or("?", |n| n.name.as_str())
        );
        if let Some(why) = unsupported(t, l) {
            out.push((true, at, format!("MACsec på kabeln {names}: {why}")));
            continue;
        }
        if !module {
            out.push((
                false,
                at,
                format!("Kärnan saknar modulen macsec, så kabeln {names} går inte att bygga."),
            ));
        }
        if m.cipher.mka() && !programs {
            out.push((
                false,
                at,
                format!(
                    "wpa_supplicant är inte installerat, så MACsec på kabeln {names} går inte att bygga. \
                     Installera wpasupplicant."
                ),
            ));
        }
        if [&m.cak, &m.cak_b]
            .iter()
            .any(|k| !k.trim().is_empty() && !cak_ok(k.trim()))
        {
            out.push((
                true,
                at,
                format!("MACsec på kabeln {names}: nyckeln (CAK) ska vara 32 eller 64 hexsiffror."),
            ));
        }
        if !m.ckn.trim().is_empty() && !ckn_ok(m.ckn.trim()) {
            out.push((
                true,
                at,
                format!("MACsec på kabeln {names}: nyckelns namn (CKN) ska vara 2 till 64 hexsiffror i par."),
            ));
        }
        if m.mismatched() {
            out.push((
                false,
                at,
                format!("MACsec på kabeln {names}: ändarna har olika nycklar, så ingen trafik går fram."),
            ));
        }
        for e in [&l.a, &l.b] {
            let Some(n) = t.node(e.node) else { continue };
            let mtu = port_mtu(n, &e.iface);
            if mtu > 65535 - OVERHEAD {
                out.push((
                    true,
                    n.id,
                    format!(
                        "{}: MTU {mtu} är för stort för MACsec, som behöver 32 byte till. Högst 65503.",
                        n.name
                    ),
                ));
            }
            if e.iface.vlans.iter().any(|v| v.mtu.is_some_and(|x| x > mtu)) {
                out.push((
                    true,
                    n.id,
                    format!(
                        "{}: ett VLAN-undergränssnitt kan inte ha större MTU än MACsec-porten ({mtu}).",
                        n.name
                    ),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "macsec_tests.rs"]
mod tests;
