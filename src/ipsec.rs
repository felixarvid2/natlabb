//! IPsec plats-till-plats i labben: IKEv2 med strongSwan.
//!
//! En IPsec-gateway är en router med vidarebefordran och en VPN-tjänst med
//! motorn `Strongswan` (`ns.services`), som WireGuard och OpenVPN i
//! `crate::vpn`. Nätlabb skriver en egen konfiguration i tjänstens katalog och
//! startar `charon` inuti nodens namnrymd. Kärnan sköter ESP (policy-baserat
//! läge, utan tunnelgränssnitt), så en dator bakom gatewayn når den andra sidans
//! nät utan att veta om tunneln:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     strongswan.conf   charons konfiguration (visas för charon som /etc/strongswan.conf)
//!     swanctl/          visas som /etc/swanctl
//!         swanctl.conf  anslutningar och hemligheter för `swanctl --load-all`
//!     run/              visas som /run
//!         charon.vici   vici-socketen som `swanctl` pratar med
//!         charon.pid    pid-filen charon skriver
//!         charon.log    charons logg
//!     service.pid       charons pid, som stoppet och liveinfon läser
//!     error.log         utskrifter från startskriptet och charon
//! ```
//!
//! # Egen charon per namnrymd
//!
//! `charon` har fasta sökvägar (`/etc/strongswan.conf`, `/etc/swanctl`,
//! `/run/charon.pid` och `/run/charon.vici`) och två gateways på samma dator
//! skulle därför krocka. Startskriptet kör varje charon i en egen mountnamnrymd
//! (`unshare -m`) där de tre sökvägarna är bindningar mot tjänstekatalogen.
//! Datorns egna `/etc` och `/run` ändras aldrig. AppArmor bedömer sökvägarna
//! som de ser ut i namnrymden, så profilerna för `charon` och `swanctl`
//! (`/etc/strongswan.conf`, `/etc/swanctl/**`, `/run/charon.*`) släpper igenom
//! dem utan några ändringar i `/etc/apparmor.d`. `swanctl` körs i samma
//! mountnamnrymd med `nsenter -t <charons pid> -m`. `stroke`-insticksmodulen
//! (`charon.ctl`) laddas inte.
//!
//! # Tunneln
//!
//! En kabel mellan två IPsec-gateways är tunneln: gatewayernas adresser på
//! kabeln är IKE-ändpunkterna, `vpn_networks` på varje gateway är näten bakom
//! den (trafikväljarna, `local_ts` och `remote_ts`), och den andra sidans nät
//! routas genom tunneln. Den med lägst nod-id kopplar upp sig (`trap|start`),
//! den andra svarar (`trap`). Fällan (`trap`) gör att trafik tar upp tunneln
//! igen när förhandlingen har nekats eller den andra sidan har startats om. Autentisering sker med en förhandsdelad nyckel
//! (`ipsec_psk`, annars skapar planen en slumpmässig per par vid varje bygge)
//! eller med certifikat (`ipsec_auth`, se `crate::ipsec_cert`). Krypteringsförslaget (`ipsec_proposal`) gäller både
//! IKE och ESP och har ett säkert standardvärde (AES-256, SHA-256, MODP-2048).
//! Nycklar och konfiguration sparas bara i tjänstekatalogen, aldrig i labbfilen
//! eller i datorns `/etc`.

use std::net::Ipv4Addr;

use crate::ipsec_cert;
use crate::model::{IpsecAuth, Link, Node, NodeId, Service, ServiceEngine, ServiceKind, Topology};
use crate::vpn::{first_ipv4, networks, parse_cidr};

/// Filen med strongSwans konfiguration.
pub const STRONGSWAN_CONF: &str = "strongswan.conf";
/// Filen med swanctl-konfigurationen.
pub const SWANCTL_CONF: &str = "swanctl.conf";
/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-ipsec";
/// `$0` i startskriptet, så att `allow` känner igen det.
pub const START_NAME: &str = "natlabb-ipsec-start";
/// `$0` i skriptet som listar SA:erna, så att `allow` känner igen det.
pub const SAS_NAME: &str = "natlabb-ipsec-sas";
/// De platser `charon` ligger på (Debian och Ubuntu, Fedora, Arch). Programmet
/// körs direkt därifrån, inte från en kopia (AppArmor-profilen gäller sökvägen).
pub const CHARON_PATHS: [&str; 3] = [
    "/usr/lib/ipsec/charon",
    "/usr/libexec/ipsec/charon",
    "/usr/lib/strongswan/charon",
];
/// Standardförslaget för IKE och ESP.
pub const DEFAULT_PROPOSAL: &str = "aes256-sha256-modp2048";
/// Bytes i en nyckel som planen skapar (32 hexadecimala tecken).
pub const PSK_BYTES: usize = 16;

/// Är `s` en IPsec-gateway med strongSwan?
pub fn is_ipsec(s: &Service) -> bool {
    s.kind == ServiceKind::Vpn && s.engine == ServiceEngine::Strongswan
}

/// Var `charon` ligger, om det är installerat.
pub fn charon_path() -> Option<&'static str> {
    CHARON_PATHS
        .iter()
        .copied()
        .find(|p| std::path::Path::new(p).is_file())
}

/// Är både `charon` och `swanctl` installerade?
pub fn installed() -> bool {
    charon_path().is_some() && crate::deps::find_in_path("swanctl").is_some()
}

/// Är `p` en av de tillåtna sökvägarna till `charon`?
pub fn charon_ok(p: &str) -> bool {
    CHARON_PATHS.contains(&p)
}

/// Är `p` ett välformat krypteringsförslag? Bara gemener, siffror, `-` och
/// `,`, så att det inte kan smyga in egna rader i konfigurationen.
pub fn proposal_ok(p: &str) -> bool {
    let p = p.trim();
    !p.is_empty()
        && p.len() <= 120
        && p.split(',').all(|t| {
            !t.is_empty()
                && !t.starts_with('-')
                && !t.ends_with('-')
                && t.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// Krypteringsförslaget för tjänsten: det egna om det är välformat, annars
/// standardförslaget.
pub fn proposal(s: &Service) -> String {
    let p = s.ipsec_proposal.trim();
    if proposal_ok(p) {
        p.to_string()
    } else {
        DEFAULT_PROPOSAL.to_string()
    }
}

/// Är `k` en godtagbar förhandsdelad nyckel? 8-64 tecken: bokstäver, siffror,
/// `.`, `_` och `-`.
pub fn psk_ok(k: &str) -> bool {
    (8..=64).contains(&k.len())
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// En förhandsdelad nyckel som planen har skapat åt två gateways.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairKey {
    pub a: NodeId,
    pub b: NodeId,
    pub psk: String,
}

/// En slumpmässig nyckel (32 hexadecimala tecken) från `/dev/urandom`.
pub fn new_psk() -> Option<String> {
    use std::io::Read;
    let mut raw = [0u8; PSK_BYTES];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut raw)
        .ok()?;
    Some(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// Är `n` en IPsec-gateway för plats-till-plats? Ger tjänstens nummer.
pub fn service_index(n: &Node) -> Option<usize> {
    n.ns.services
        .iter()
        .position(|s| is_ipsec(s) && s.vpn_mode.is_site_to_site())
}

/// Nycklarna för varje par av IPsec-gateways som har en kabel mellan sig.
/// Nycklarna skapas en gång per plan, så att båda sidorna får samma. Går
/// `/dev/urandom` inte att läsa blir listan tom och ingen tunnel byggs.
pub fn pair_keys(t: &Topology) -> Vec<PairKey> {
    let mut out: Vec<PairKey> = Vec::new();
    for l in &t.links {
        let (a, b) = (l.a.node.min(l.b.node), l.a.node.max(l.b.node));
        let both = [a, b]
            .iter()
            .all(|id| t.node(*id).is_some_and(|n| service_index(n).is_some()));
        if a == b || !both || out.iter().any(|k| k.a == a && k.b == b) {
            continue;
        }
        let Some(psk) = new_psk() else {
            return Vec::new();
        };
        out.push(PairKey { a, b, psk });
    }
    out
}

/// Nyckeln för paret `x` och `y`: den egna nyckeln på gatewayn med lägst
/// nod-id, annars den andra sidans, annars den som planen skapade.
pub fn pair_psk(t: &Topology, x: NodeId, y: NodeId, keys: &[PairKey]) -> Option<String> {
    let (a, b) = (x.min(y), x.max(y));
    let own = |id: NodeId| -> Option<String> {
        let n = t.node(id)?;
        let s = &n.ns.services[service_index(n)?];
        let k = s.ipsec_psk.trim();
        psk_ok(k).then(|| k.to_string())
    };
    own(a)
        .or_else(|| own(b))
        .or_else(|| keys.iter().find(|k| k.a == a && k.b == b).map(|k| k.psk.clone()))
}

/// Den andra sidan av en tunnel: en annan IPsec-gateway på kabeln.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Namnet på anslutningen (`till_<nod>`).
    pub conn: String,
    pub name: String,
    /// Den egna adressen på kabeln.
    pub local: Ipv4Addr,
    /// Den andra sidans adress på kabeln.
    pub remote: Ipv4Addr,
    /// Näten bakom den här gatewayn (trafikväljare).
    pub local_ts: Vec<String>,
    /// Näten bakom den andra gatewayn.
    pub remote_ts: Vec<String>,
    pub psk: String,
    /// Den här sidan kopplar upp sig (`trap|start`); annars svarar den (`trap`).
    pub initiator: bool,
    /// Identiteterna (egen och den väntade) vid inloggning med certifikat.
    pub cert_ids: Option<(String, String)>,
}

/// Namnet på en anslutning: nodens namn med bara bokstäver, siffror, `_` och `-`.
fn conn_name(peer: &str) -> String {
    let clean: String = peer
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("till_{clean}")
}

/// Trafikväljarna för en sida: näten, eller bara gatewayns egen adress på
/// kabeln när inga nät är angivna.
fn selectors(list: &[String], own: Ipv4Addr) -> Vec<String> {
    let nets = networks(list);
    if nets.is_empty() {
        vec![format!("{own}/32")]
    } else {
        nets
    }
}

/// Tunnlarna för tjänst `index` på `n`: en för varje kabel till en annan
/// IPsec-gateway med plats-till-plats. Båda sidorna måste ha en IPv4-adress
/// på kabeln och en nyckel.
pub fn peers(t: &Topology, n: &Node, index: usize, keys: &[PairKey]) -> Vec<Peer> {
    let Some(s) = n.ns.services.get(index) else {
        return Vec::new();
    };
    if !is_ipsec(s) || !s.vpn_mode.is_site_to_site() {
        return Vec::new();
    }
    let mut out: Vec<Peer> = Vec::new();
    let mut seen: Vec<NodeId> = Vec::new();
    for l in t.links_of(n.id) {
        let Some((own, other)) = l.ends_for(n.id) else {
            continue;
        };
        if other.node == n.id || seen.contains(&other.node) {
            continue;
        }
        let Some(pn) = t.node(other.node) else { continue };
        let Some(pi) = service_index(pn) else { continue };
        let (Some(local), Some(remote)) = (first_ipv4(&own.iface.addrs), first_ipv4(&other.iface.addrs))
        else {
            continue;
        };
        let cert = s.ipsec_auth == IpsecAuth::Certificate;
        let psk = if cert {
            String::new()
        } else {
            let Some(psk) = pair_psk(t, n.id, pn.id, keys) else {
                continue;
            };
            psk
        };
        seen.push(pn.id);
        out.push(Peer {
            conn: conn_name(&pn.name),
            name: pn.name.clone(),
            local,
            remote,
            local_ts: selectors(&s.vpn_networks, local),
            remote_ts: selectors(&pn.ns.services[pi].vpn_networks, remote),
            psk,
            initiator: n.id < pn.id,
            cert_ids: cert.then(|| {
                (
                    ipsec_cert::identity(&n.name, s),
                    ipsec_cert::expected_identity(&pn.name),
                )
            }),
        });
    }
    out
}

/// Är kabeln `l` en IPsec-tunnel mellan två gateways?
pub fn link_is_tunnel(t: &Topology, l: &Link) -> bool {
    [l.a.node, l.b.node]
        .iter()
        .all(|id| t.node(*id).is_some_and(|n| service_index(n).is_some()))
}

/// strongSwans konfiguration (`strongswan.conf`) för tjänsten i `dir`. Bara de
/// insticksmoduler som behövs för förhandsdelade nycklar laddas (inte `stroke`,
/// som skulle skapa `charon.ctl`), och loggen skrivs till `/run/charon.log`
/// (tjänstekatalogens `run/charon.log`).
pub fn strongswan_conf() -> String {
    "# Nätlabb: strongSwan (charon) för en IPsec-gateway.\n\
     charon {\n\
     \x20   load_modular = no\n\
     \x20   load = random nonce openssl pem pkcs1 pkcs8 pubkey x509 constraints revocation hmac sha1 sha2 aes gcm kdf kernel-netlink socket-default vici updown\n\
     \x20   filelog {\n\
     \x20       natlabb {\n\
     \x20           path = /run/charon.log\n\
     \x20           default = 1\n\
     \x20           ike = 2\n\
     \x20           append = yes\n\
     \x20           flush_line = yes\n\
     \x20       }\n\
     \x20   }\n\
     }\n\
     swanctl {\n\
     \x20   load = pem pkcs1 openssl random nonce\n\
     }\n"
        .to_string()
}

/// Som `strongswan_conf`, men när gatewayn loggar in med certifikat: `swanctl`
/// måste kunna läsa nycklarna, certifikaten och spärrlistan.
fn strongswan_conf_for(s: &Service) -> String {
    let conf = strongswan_conf();
    if s.ipsec_auth != IpsecAuth::Certificate {
        return conf;
    }
    conf.replace(
        "load = pem pkcs1 openssl random nonce",
        "load = pem pkcs1 pkcs8 pubkey x509 openssl random nonce",
    )
}

/// swanctl-konfigurationen (`swanctl.conf`) för tjänst `index` på `n`: en
/// IKEv2-anslutning med ett barn (ESP i tunnelläge) för varje peer.
pub fn swanctl_conf(n: &Node, index: usize, peers: &[Peer]) -> String {
    let Some(s) = n.ns.services.get(index) else {
        return String::new();
    };
    if !is_ipsec(s) || peers.is_empty() {
        return String::new();
    }
    let proposal = proposal(s);
    let mut out = format!(
        "# Nätlabb: IPsec (strongSwan) på {}.\nconnections {{\n",
        node_comment(&n.name)
    );
    for p in peers {
        let (local_auth, remote_auth) = match &p.cert_ids {
            Some((own, other)) => (
                format!(
                    "            auth = pubkey\n            certs = {}\n            id = {own}\n",
                    ipsec_cert::CERT_FILE
                ),
                format!(
                    "            auth = pubkey\n            cacerts = {}\n            id = {other}\n",
                    ipsec_cert::CA_FILE
                ),
            ),
            None => (
                format!("            auth = psk\n            id = {}\n", p.local),
                format!("            auth = psk\n            id = {}\n", p.remote),
            ),
        };
        out.push_str(&format!(
            "    {conn} {{\n\
             \x20       version = 2\n\
             \x20       local_addrs = {local}\n\
             \x20       remote_addrs = {remote}\n\
             \x20       proposals = {proposal}\n\
             \x20       mobike = no\n\
             \x20       dpd_delay = 30s\n\
             \x20       local {{\n\
             {local_auth}\
             \x20       }}\n\
             \x20       remote {{\n\
             {remote_auth}\
             \x20       }}\n\
             \x20       children {{\n\
             \x20           {conn} {{\n\
             \x20               local_ts = {lts}\n\
             \x20               remote_ts = {rts}\n\
             \x20               esp_proposals = {proposal}\n\
             \x20               mode = tunnel\n\
             \x20               start_action = {action}\n\
             \x20           }}\n\
             \x20       }}\n\
             \x20   }}\n",
            conn = p.conn,
            local = p.local,
            remote = p.remote,
            lts = p.local_ts.join(","),
            rts = p.remote_ts.join(","),
            action = if p.initiator { "trap|start" } else { "trap" },
        ));
    }
    out.push_str("}\nsecrets {\n");
    for p in peers.iter().filter(|p| p.cert_ids.is_none()) {
        out.push_str(&format!(
            "    ike-{conn} {{\n\
             \x20       id-1 = {local}\n\
             \x20       id-2 = {remote}\n\
             \x20       secret = \"{psk}\"\n\
             \x20   }}\n",
            conn = p.conn,
            local = p.local,
            remote = p.remote,
            psk = p.psk,
        ));
    }
    out.push_str("}\n");
    out
}

/// Nodens namn som kommentar: en rad utan kontrolltecken.
fn node_comment(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Katalogen för tjänst `index` på `n`.
fn dir_of(n: &Node, index: usize) -> String {
    crate::services::paths_of(&n.name, &n.ns.services[index], index).dir
}

/// Skriptet som skriver strongSwans och swanctl:s konfiguration. Bara root får
/// läsa filerna, eftersom den förhandsdelade nyckeln står i dem.
pub fn setup_script() -> &'static str {
    "#!/bin/sh\n\
     # Nätlabb: skriver IPsec-gatewayns konfiguration.\n\
     set -e\n\
     d=\"$1\"\n\
     mkdir -p \"$d/run\" \"$d/swanctl\"\n\
     printf '%s' \"$2\" | base64 -d > \"$d/strongswan.conf\"\n\
     printf '%s' \"$3\" | base64 -d > \"$d/swanctl/swanctl.conf\"\n\
     chmod 700 \"$d\"\n\
     chmod 600 \"$d/strongswan.conf\" \"$d/swanctl/swanctl.conf\"\n"
}

/// argv (utan `ip netns exec`) som skriver konfigurationen i tjänstekatalogen.
/// Tom när noden inte har någon tunnel att skriva (saknar adress eller nyckel).
pub fn setup_argv(t: &Topology, n: &Node, index: usize, keys: &[PairKey]) -> Vec<String> {
    let conf = swanctl_conf(n, index, &peers(t, n, index, keys));
    if conf.is_empty() {
        return Vec::new();
    }
    let dir = dir_of(n, index);
    vec![
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        dir.clone(),
        crate::services::base64(&strongswan_conf_for(&n.ns.services[index])),
        crate::services::base64(&conf),
    ]
}

/// Startskriptet: kör `charon` i bakgrunden i en egen mountnamnrymd (se
/// modulens beskrivning), väntar på vici-socketen och läser in swanctl-
/// konfigurationen. `$2` är sökvägen till `charon`.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar IPsec-gatewayn (charon) i tjänstekatalogen.
set -e
d="$1"
sock="$d/run/charon.vici"
for f in /etc/strongswan.conf /etc/swanctl; do
    if [ ! -e "$f" ]; then
        echo "Nätlabb: $f saknas (installera strongswan-charon och strongswan-swanctl)" >>"$d/error.log"
        exit 1
    fi
done
mkdir -p "$d/run" "$d/swanctl"
rm -f "$d/service.pid" "$d/run/charon.vici" "$d/run/charon.pid"
# charon har fasta sökvägar. Varje charon får en egen mountnamnrymd där
# /etc/strongswan.conf, /etc/swanctl och /run är bindningar mot tjänstekatalogen
# (datorns egna filer rörs inte). Pid-filen skrivs innan /run byts ut.
unshare -m --propagation private sh -c 'mount --bind "$1/strongswan.conf" /etc/strongswan.conf && mount --bind "$1/swanctl" /etc/swanctl && echo $$ > "$1/service.pid" && mount --bind "$1/run" /run && exec "$2"' charon "$d" "$2" </dev/null >>"$d/error.log" 2>&1 &
i=0
while [ ! -S "$sock" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: charon startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
nsenter -t "$(cat "$d/service.pid")" -m swanctl --load-all >>"$d/error.log" 2>&1
"#
}

/// Skriptet som listar SA:erna: kör `swanctl --list-sas` i charons
/// mountnamnrymd (`$1` är tjänstekatalogen).
pub fn sas_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: listar IPsec-gatewayns SA:er, certifikatet (bara offentliga delar)
# och de senaste raderna om inloggningen.
set -e
nsenter -t "$(cat "$1/service.pid")" -m swanctl --list-sas
grep -q 'auth = pubkey' "$1/swanctl/swanctl.conf" || exit 0
openssl x509 -in "$1/swanctl/x509/gw.pem" -noout -subject -issuer -enddate -fingerprint -sha256 | sed 's/^/NATLABB-CERT /'
sed 's/^/NATLABB-CA /' "$1/swanctl/x509ca/ca.pem"
grep -E 'revoked|certificate invalid|certificate is not valid|no issuer certificate|constraint check|no matching peer config|verification failed|MAC mismatched|AUTHENTICATION_FAILED|NO_PROPOSAL_CHOSEN' "$1/run/charon.log" | tail -n 8 | sed 's/^/NATLABB-LOG /' || true
"#
}

/// argv (utan `ip netns exec`) som startar charon i tjänstekatalogen. Tom när
/// tjänsten inte är en IPsec-gateway eller `charon` saknas.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    if !n.ns.services.get(index).is_some_and(is_ipsec) {
        return Vec::new();
    }
    let Some(charon) = charon_path() else {
        return Vec::new();
    };
    start_argv_with(n, index, charon)
}

/// Som `start_argv`, med en given sökväg till `charon`.
pub fn start_argv_with(n: &Node, index: usize, charon: &str) -> Vec<String> {
    vec![
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        dir_of(n, index),
        charon.to_string(),
    ]
}

/// argv som listar SA:erna (`swanctl --list-sas` i charons mountnamnrymd).
/// Tom när tjänsten inte är en IPsec-gateway.
pub fn list_sas_argv(node: &str, s: &Service, index: usize) -> Vec<String> {
    if !is_ipsec(s) {
        return Vec::new();
    }
    vec![
        "sh".to_string(),
        "-c".to_string(),
        sas_script().to_string(),
        SAS_NAME.to_string(),
        crate::services::paths_of(node, s, index).dir,
    ]
}

/// Raderna ur `swanctl`:s utskrift som visar SA:erna. Meddelanden om
/// insticksmoduler och kataloger som saknas tas bort.
pub fn clean_output(output: &str) -> String {
    output
        .lines()
        .filter(|l| {
            !l.starts_with("NATLABB-")
                && !l.starts_with("plugin '")
                && !l.starts_with("opening directory")
                && !l.trim().is_empty()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Sammanfattning av SA:erna ur `swanctl --list-sas`: antal IKE- och CHILD-SA
/// och räknarna för trafiken (byte och paket in och ut).
pub fn sa_summary(output: &str) -> String {
    let (mut ike, mut child) = (0u32, 0u32);
    let (mut bin, mut pin, mut bout, mut pout) = (0u64, 0u64, 0u64, 0u64);
    for l in output.lines() {
        let t = l.trim();
        if t.contains("ESTABLISHED") && t.contains("IKEv") {
            ike += 1;
        }
        if t.contains("INSTALLED") && t.contains("ESP") {
            child += 1;
        }
        // strongSwan 5.9: "in  c1234567,  84 bytes,  1 packets,  3s ago" och
        // "out c7654321,  84 bytes,  1 packets,  3s ago".
        let dir_in = t.starts_with("in ");
        if (dir_in || t.starts_with("out ")) && !t.contains("bytes_") {
            let toks: Vec<&str> = t.split([',', ' ', '(']).filter(|x| !x.is_empty()).collect();
            for (i, w) in toks.iter().enumerate().skip(1) {
                let Ok(n) = toks[i - 1].parse::<u64>() else {
                    continue;
                };
                match (*w, dir_in) {
                    ("bytes", true) => bin += n,
                    ("bytes", false) => bout += n,
                    ("packets" | "pkts", true) => pin += n,
                    ("packets" | "pkts", false) => pout += n,
                    _ => {}
                }
            }
            continue;
        }
        // "AES_CBC-256/HMAC_SHA2_256_128, 84 bytes_i (1 pkts, 3s ago), 84 bytes_o (1 pkts, 3s ago)"
        for (key, bytes, pkts) in [("bytes_i", &mut bin, &mut pin), ("bytes_o", &mut bout, &mut pout)] {
            if let Some(i) = t.find(key) {
                let head = &t[..i];
                if let Some(b) = head
                    .rsplit(|c: char| !c.is_ascii_digit())
                    .find(|x| !x.is_empty())
                    .and_then(|x| x.parse::<u64>().ok())
                {
                    *bytes += b;
                }
                let tail = &t[i + key.len()..];
                if let Some(p) = tail
                    .trim_start_matches([' ', '('])
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                {
                    *pkts += p;
                }
            }
        }
    }
    if ike == 0 {
        return "ingen SA är uppe".into();
    }
    format!("{ike} IKE-SA, {child} CHILD-SA, in {bin} byte ({pin} paket), ut {bout} byte ({pout} paket)")
}

/// Problem med en IPsec-gateway som `validate` visar som varningar.
pub fn problems(t: &Topology, n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let mut out = Vec::new();
    if !is_ipsec(s) {
        return out;
    }
    if !s.vpn_mode.is_site_to_site() {
        out.push(format!(
            "IPsec i {} stöder bara plats-till-plats, så ingen tunnel byggs för fjärråtkomst.",
            n.name
        ));
        return out;
    }
    if !s.ipsec_proposal.trim().is_empty() && !proposal_ok(&s.ipsec_proposal) {
        out.push(format!(
            "Krypteringsförslaget \"{}\" i {} är inte välformat (t.ex. aes256-sha256-modp2048), \
             så standardförslaget används.",
            s.ipsec_proposal.trim(),
            n.name
        ));
    }
    if !s.ipsec_psk.trim().is_empty() && !psk_ok(s.ipsec_psk.trim()) {
        out.push(format!(
            "Den förhandsdelade nyckeln i {} är inte godtagbar (8-64 tecken: bokstäver, siffror, \
             punkt, understreck och bindestreck), så en nyckel skapas vid bygget.",
            n.name
        ));
    }
    for net in &s.vpn_networks {
        if !net.trim().is_empty() && parse_cidr(net).is_none() {
            out.push(format!(
                "\"{net}\" i {} är inte ett giltigt nät (t.ex. 10.20.0.0/24), så det skyddas inte \
                 av tunneln.",
                n.name
            ));
        }
    }
    if networks(&s.vpn_networks).is_empty() {
        out.push(format!(
            "{} har inga nät bakom sig angivna för IPsec, så bara gatewayns egen adress skyddas av \
             tunneln. Ange näten bakom gatewayn.",
            n.name
        ));
    }
    let mut tunnels = 0;
    for l in t.links_of(n.id) {
        let Some((_, other)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(pn) = t.node(other.node) else { continue };
        let Some(pi) = service_index(pn) else { continue };
        tunnels += 1;
        let ps = &pn.ns.services[pi];
        if first_ipv4(&other.iface.addrs).is_none() {
            out.push(format!(
                "Kabeln mellan {} och {} har ingen IPv4-adress på {}, så tunnelns ändpunkt saknas. \
                 Ge gränssnittet en adress.",
                n.name, pn.name, pn.name
            ));
        }
        // Bara en av sidorna rapporterar de gemensamma problemen.
        if n.id < pn.id {
            let (a, b) = (s.ipsec_psk.trim(), ps.ipsec_psk.trim());
            let psk = s.ipsec_auth == IpsecAuth::Psk && ps.ipsec_auth == IpsecAuth::Psk;
            if let Some(why) = ipsec_cert::auth_problem((&n.name, s), (&pn.name, ps)) {
                out.push(format!("Ingen tunnel mellan {} och {}: {why}.", n.name, pn.name));
            }
            if psk && psk_ok(a) && psk_ok(b) && a != b {
                out.push(format!(
                    "{} och {} har olika förhandsdelade nycklar; nyckeln på {} används på båda \
                     sidorna.",
                    n.name, pn.name, n.name
                ));
            }
            if proposal(s) != proposal(ps) {
                out.push(format!(
                    "{} och {} har olika krypteringsförslag ({} och {}), så förhandlingen kan \
                     misslyckas. Använd samma förslag.",
                    n.name,
                    pn.name,
                    proposal(s),
                    proposal(ps)
                ));
            }
        }
    }
    if s.ipsec_auth == IpsecAuth::Psk && !s.ipsec_cert.is_normal() {
        out.push(format!(
            "Certifikatvalet \"{}\" i {} har ingen verkan så länge inloggningen är delad nyckel.",
            s.ipsec_cert.label(),
            n.name
        ));
    }
    if s.ipsec_auth == IpsecAuth::Certificate && crate::deps::find_in_path("openssl").is_none() {
        out.push(format!(
            "openssl saknas, så certifikaten för {} kan inte skapas.",
            n.name
        ));
    }
    if tunnels == 0 {
        out.push(format!(
            "{} är en IPsec-gateway för plats-till-plats men har ingen kabel till en annan \
             IPsec-gateway, så det blir ingen tunnel. Koppla en kabel till en annan IPsec-gateway.",
            n.name
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Appliance, NodeKind, VpnMode};

    fn router(name: &str, nets: &[&str]) -> Node {
        let mut n = Node {
            machine: None,
            mka: Default::default(),
            id: 0,
            name: name.into(),
            kind: NodeKind::Router,
            pos: [0.0, 0.0],
            appliance: Appliance::Vpn,
            lldp: false,
            flow_export: None,
            ssh: Default::default(),
            metrics: None,
            ns: crate::model::NsConfig::default(),
            switch: crate::model::SwitchConfig::default(),
            vm: crate::model::VmConfig::default(),
            azure: crate::model::AzureConfig::default(),
            aws: Default::default(),
            container: crate::model::ContainerConfig::default(),
        };
        n.ns.forwarding = true;
        n.ns.services.push(Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Strongswan,
            vpn_networks: nets.iter().map(|x| x.to_string()).collect(),
            ..Service::default()
        });
        n
    }

    /// gw1 (10.98.0.1) - gw2 (10.98.0.2) med var sitt nät bakom sig.
    pub(crate) fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Router, [100.0, 0.0]);
        for (id, name, nets) in [(a, "gw1", "10.1.0.0/24"), (b, "gw2", "10.2.0.0/24")] {
            let mut r = router(name, &[nets]);
            r.id = id;
            r.pos = t.node(id).unwrap().pos;
            *t.node_mut(id).unwrap() = r;
        }
        let l = t.add_link(a, b);
        let link = t.link_mut(l).unwrap();
        let (ea, eb) = if link.a.node == a {
            (&mut link.a, &mut link.b)
        } else {
            (&mut link.b, &mut link.a)
        };
        ea.iface.name = "eth1".into();
        ea.iface.addrs = vec!["10.98.0.1/24".into()];
        eb.iface.name = "eth1".into();
        eb.iface.addrs = vec!["10.98.0.2/24".into()];
        (t, a, b)
    }

    #[test]
    fn motorn_och_forslaget() {
        let mut s = Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Strongswan,
            ..Service::default()
        };
        assert!(is_ipsec(&s));
        assert_eq!(crate::services::port(&s), 500);
        assert_eq!(proposal(&s), DEFAULT_PROPOSAL);
        s.ipsec_proposal = " aes256gcm16-prfsha384-ecp384, aes128-sha1-modp1024".into();
        assert_eq!(proposal(&s), DEFAULT_PROPOSAL, "mellanslag nekas");
        s.ipsec_proposal = "aes256gcm16-prfsha384-ecp384,aes128-sha1-modp1024".into();
        assert_eq!(proposal(&s), s.ipsec_proposal);
        for bad in ["", "a b", "a\nb", "A", "a,,b", "-a", "a;b", "a{b"] {
            assert!(!proposal_ok(bad), "{bad:?}");
        }
        assert!(psk_ok("abcdefgh"));
        assert!(!psk_ok("kort"));
        assert!(!psk_ok("med mellanslag"));
        assert!(!psk_ok("med\"citat12"));
        assert!(!psk_ok(&"a".repeat(65)));
        assert!(!is_ipsec(&Service {
            kind: ServiceKind::Web,
            engine: ServiceEngine::Strongswan,
            ..Service::default()
        }));
        assert!(new_psk().is_some_and(|k| k.len() == 32 && psk_ok(&k)));
        assert!(charon_ok("/usr/lib/ipsec/charon"));
        assert!(!charon_ok("/tmp/charon"));
    }

    #[test]
    fn peers_och_nycklar() {
        let (mut t, a, b) = lab();
        // Utan nycklar blir det ingen peer.
        assert!(peers(&t, t.node(a).unwrap(), 0, &[]).is_empty());
        let keys = vec![PairKey {
            a,
            b,
            psk: "slumpmassig1234".into(),
        }];
        let pa = peers(&t, t.node(a).unwrap(), 0, &keys);
        let pb = peers(&t, t.node(b).unwrap(), 0, &keys);
        assert_eq!(pa.len(), 1);
        assert_eq!(pa[0].conn, "till_gw2");
        assert_eq!(pa[0].local, Ipv4Addr::new(10, 98, 0, 1));
        assert_eq!(pa[0].remote, Ipv4Addr::new(10, 98, 0, 2));
        assert_eq!(pa[0].local_ts, vec!["10.1.0.0/24".to_string()]);
        assert_eq!(pa[0].remote_ts, vec!["10.2.0.0/24".to_string()]);
        assert!(pa[0].initiator && !pb[0].initiator);
        assert_eq!(pb[0].local_ts, pa[0].remote_ts);
        assert_eq!(pa[0].psk, pb[0].psk);
        // En egen nyckel på lägsta id går före den skapade, och den andra
        // sidans används när den första saknas.
        t.node_mut(b).unwrap().ns.services[0].ipsec_psk = "bnyckel-bnyckel".into();
        assert_eq!(pair_psk(&t, a, b, &keys).as_deref(), Some("bnyckel-bnyckel"));
        t.node_mut(a).unwrap().ns.services[0].ipsec_psk = "anyckel-anyckel".into();
        assert_eq!(pair_psk(&t, b, a, &keys).as_deref(), Some("anyckel-anyckel"));
        // Ogiltig egen nyckel hoppas över.
        t.node_mut(a).unwrap().ns.services[0].ipsec_psk = "kort".into();
        assert_eq!(pair_psk(&t, a, b, &keys).as_deref(), Some("bnyckel-bnyckel"));
        // Utan nät används gatewayns egen adress.
        t.node_mut(a).unwrap().ns.services[0].vpn_networks.clear();
        let pa = peers(&t, t.node(a).unwrap(), 0, &keys);
        assert_eq!(pa[0].local_ts, vec!["10.98.0.1/32".to_string()]);
        // Fjärråtkomst bygger ingen tunnel.
        t.node_mut(a).unwrap().ns.services[0].vpn_mode = VpnMode::RemoteAccess;
        assert!(peers(&t, t.node(a).unwrap(), 0, &keys).is_empty());
    }

    #[test]
    fn pair_keys_for_varje_par() {
        let (t, a, b) = lab();
        let k = pair_keys(&t);
        assert_eq!(k.len(), 1);
        assert_eq!((k[0].a, k[0].b), (a.min(b), a.max(b)));
        assert!(psk_ok(&k[0].psk));
    }

    #[test]
    fn swanctl_konfigurationen() {
        let (t, a, b) = lab();
        let keys = vec![PairKey {
            a,
            b,
            psk: "slumpmassig1234".into(),
        }];
        let conf_a = swanctl_conf(t.node(a).unwrap(), 0, &peers(&t, t.node(a).unwrap(), 0, &keys));
        assert!(conf_a.contains("till_gw2 {"));
        assert!(conf_a.contains("local_addrs = 10.98.0.1"));
        assert!(conf_a.contains("remote_addrs = 10.98.0.2"));
        assert!(conf_a.contains("proposals = aes256-sha256-modp2048"));
        assert!(conf_a.contains("esp_proposals = aes256-sha256-modp2048"));
        assert!(conf_a.contains("local_ts = 10.1.0.0/24"));
        assert!(conf_a.contains("remote_ts = 10.2.0.0/24"));
        assert!(conf_a.contains("start_action = trap|start"));
        assert!(conf_a.contains("dpd_delay = 30s"));
        assert!(conf_a.contains("auth = psk"));
        assert!(conf_a.contains("secret = \"slumpmassig1234\""));
        assert!(conf_a.contains("id-1 = 10.98.0.1"));
        assert!(conf_a.contains("id-2 = 10.98.0.2"));
        let conf_b = swanctl_conf(t.node(b).unwrap(), 0, &peers(&t, t.node(b).unwrap(), 0, &keys));
        assert!(conf_b.contains("start_action = trap"));
        assert!(conf_b.contains("local_ts = 10.2.0.0/24"));
        // Klamrarna går jämnt ut, så filen går att läsa in.
        for c in [&conf_a, &conf_b] {
            assert_eq!(c.matches('{').count(), c.matches('}').count());
        }
        assert_eq!(swanctl_conf(t.node(a).unwrap(), 0, &[]), "");
    }

    #[test]
    fn certifikat_i_stallet_for_nyckel() {
        let (mut t, a, b) = lab();
        for id in [a, b] {
            t.node_mut(id).unwrap().ns.services[0].ipsec_auth = IpsecAuth::Certificate;
        }
        // Ingen nyckel behövs, och ingen skrivs.
        let p = peers(&t, t.node(a).unwrap(), 0, &[]);
        let conf = swanctl_conf(t.node(a).unwrap(), 0, &p);
        assert!(conf.contains("auth = pubkey") && conf.contains("certs = gw.pem"));
        assert!(conf.contains("id = gw1.natlabb") && conf.contains("id = gw2.natlabb"));
        assert!(conf.contains("cacerts = ca.pem"));
        assert!(!conf.contains("secret = "), "{conf}");
        assert_eq!(conf.matches('{').count(), conf.matches('}').count());
        assert!(problems(&t, t.node(a).unwrap(), 0).is_empty() || !installed());
        // Olika inloggning eller ett felaktigt certifikat varnar.
        t.node_mut(b).unwrap().ns.services[0].ipsec_cert = crate::model::IpsecCert::Revoked;
        let w = problems(&t, t.node(a.min(b)).unwrap(), 0).join("\n");
        assert!(w.contains("spärrat"), "{w}");
        t.node_mut(b).unwrap().ns.services[0].ipsec_auth = IpsecAuth::Psk;
        let w = problems(&t, t.node(a.min(b)).unwrap(), 0).join("\n");
        assert!(w.contains("delad nyckel"), "{w}");
        let w = problems(&t, t.node(b).unwrap(), 0).join("\n");
        assert!(w.contains("ingen verkan"), "{w}");
    }

    #[test]
    fn strongswan_konfigurationen_ar_egen_per_katalog() {
        let c = strongswan_conf();
        // Sökvägarna är de som charon ser i sin egen mountnamnrymd.
        assert!(c.contains("path = /run/charon.log"));
        assert!(!c.contains("/run/natlabb"));
        // stroke (charon.ctl) laddas inte.
        assert!(!c.contains("stroke"));
        assert_eq!(c.matches('{').count(), c.matches('}').count());
    }

    #[test]
    fn skripten_och_kommandona() {
        let (t, a, b) = lab();
        let keys = vec![PairKey {
            a,
            b,
            psk: "slumpmassig1234".into(),
        }];
        let n = t.node(a).unwrap();
        let setup = setup_argv(&t, n, 0, &keys);
        assert_eq!(setup[0..4], ["sh", "-c", setup_script(), SETUP_NAME]);
        assert_eq!(setup[4], "/run/natlabb/svc/gw1/s0");
        assert!(setup_argv(&t, n, 0, &[]).is_empty());
        let start = start_argv_with(n, 0, CHARON_PATHS[0]);
        assert_eq!(start[3], START_NAME);
        assert_eq!(start[4], "/run/natlabb/svc/gw1/s0");
        assert_eq!(start[5], "/usr/lib/ipsec/charon");
        // Startskriptet binder charon.pid, kör charon direkt och läser in
        // konfigurationen mot den egna socketen.
        let sc = start_script();
        assert!(sc.contains("unshare -m"));
        assert!(sc.contains("mount --bind"));
        assert!(sc.contains("--propagation private"));
        assert!(sc.contains("mount --bind \"$1/run\" /run"));
        assert!(sc.contains("nsenter -t"));
        assert!(sc.contains("swanctl --load-all"));
        assert!(!sc.contains("/var/run/charon.pid"));
        assert!(!sc.contains("charon.ctl"));
        let list = list_sas_argv("gw1", &n.ns.services[0], 0);
        assert_eq!(list[0..4], ["sh", "-c", sas_script(), SAS_NAME]);
        assert_eq!(list[4], "/run/natlabb/svc/gw1/s0");
        // Två gateways får olika kataloger, alltså olika socketar och pid-filer.
        let other = start_argv_with(t.node(b).unwrap(), 0, CHARON_PATHS[0]);
        assert_ne!(start[4], other[4]);
    }

    #[test]
    fn sa_utskriften() {
        let out = "plugin 'ldap': failed to load - ldap_plugin_create not found\n\
natlabb: #1, ESTABLISHED, IKEv2, e655ae0ad4c59a02_i* 09e904a7835a87a4_r\n\
  local  '10.98.0.1' @ 10.98.0.1[4500]\n\
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048\n\
  established 2s ago, rekeying in 13860s\n\
  till_gw2: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128/MODP_2048\n\
    installed 2s ago, rekeying in 3300s, expires in 3958s\n\
    in  c1/1, 336 bytes_i (4 pkts, 0s ago), 0 bytes_o\n\
    out c2/2, 0 bytes_i, 252 bytes_o (3 pkts, 1s ago)\n\
    local  10.1.0.0/24\n\
    remote 10.2.0.0/24\n";
        let s = sa_summary(out);
        assert_eq!(
            s,
            "1 IKE-SA, 1 CHILD-SA, in 336 byte (4 paket), ut 252 byte (3 paket)"
        );
        // Formatet i strongSwan 5.9.
        let out59 = "natlabb: #1, ESTABLISHED, IKEv2, a_i* b_r\n\
  net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128/MODP_2048\n\
    in  c1234567,   168 bytes,     2 packets,     1s ago\n\
    out c7654321,    84 bytes,     1 packets,     1s ago\n";
        assert_eq!(
            sa_summary(out59),
            "1 IKE-SA, 1 CHILD-SA, in 168 byte (2 paket), ut 84 byte (1 paket)"
        );
        assert_eq!(sa_summary(""), "ingen SA är uppe");
        assert!(!clean_output(out).contains("plugin"));
        assert!(clean_output(out).contains("ESTABLISHED"));
    }

    #[test]
    fn varningar() {
        let (mut t, a, b) = lab();
        assert!(
            problems(&t, t.node(a).unwrap(), 0).is_empty(),
            "{:?}",
            problems(&t, t.node(a).unwrap(), 0)
        );
        t.node_mut(a).unwrap().ns.services[0].ipsec_proposal = "fel förslag".into();
        t.node_mut(a).unwrap().ns.services[0].ipsec_psk = "kort".into();
        t.node_mut(a).unwrap().ns.services[0].vpn_networks = vec!["fel".into()];
        let p = problems(&t, t.node(a).unwrap(), 0).join("\n");
        assert!(p.contains("Krypteringsförslaget"), "{p}");
        assert!(p.contains("förhandsdelade nyckeln"), "{p}");
        assert!(p.contains("inte ett giltigt nät"), "{p}");
        assert!(p.contains("inga nät bakom sig"), "{p}");
        // Olika nycklar och förslag rapporteras av den med lägst id.
        t.node_mut(a).unwrap().ns.services[0] = t.node(b).unwrap().ns.services[0].clone();
        t.node_mut(a).unwrap().ns.services[0].ipsec_psk = "aaaaaaaa1".into();
        t.node_mut(b).unwrap().ns.services[0].ipsec_psk = "bbbbbbbb1".into();
        t.node_mut(b).unwrap().ns.services[0].ipsec_proposal = "aes128-sha1-modp1024".into();
        let p = problems(&t, t.node(a.min(b)).unwrap(), 0).join("\n");
        assert!(p.contains("olika förhandsdelade nycklar"), "{p}");
        assert!(p.contains("olika krypteringsförslag"), "{p}");
        assert!(
            !problems(&t, t.node(a.max(b)).unwrap(), 0)
                .join("\n")
                .contains("olika")
        );
        // Utan kabel till en annan gateway blir det ingen tunnel.
        t.links.clear();
        let p = problems(&t, t.node(a).unwrap(), 0).join("\n");
        assert!(p.contains("ingen kabel till en annan IPsec-gateway"), "{p}");
        t.node_mut(a).unwrap().ns.services[0].vpn_mode = VpnMode::RemoteAccess;
        assert!(problems(&t, t.node(a).unwrap(), 0)[0].contains("bara plats-till-plats"));
    }

    #[test]
    fn kabeln_ar_en_tunnel() {
        let (t, _, _) = lab();
        assert!(link_is_tunnel(&t, &t.links[0]));
        let mut t2 = t.clone();
        t2.nodes[0].ns.services.clear();
        assert!(!link_is_tunnel(&t2, &t2.links[0]));
    }
}
