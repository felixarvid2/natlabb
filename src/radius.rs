//! RADIUS-server i labben: FreeRADIUS.
//!
//! En RADIUS-server är en vanlig L3-nod med en tjänst av slaget `Radius`
//! (`ns.services`). Switchar med 802.1X (se `crate::dot1x`) frågar den om en
//! dators namn och lösenord. Inloggningen är PEAP med MSCHAPv2:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     raddb/radiusd.conf   konfigurationen
//!     raddb/clients.conf   switcharna och den delade hemligheten
//!     raddb/users          användarna med NT-hashar
//!     raddb/key.pem, cert.pem   eget certifikat, nytt varje gång filerna skrivs
//!     log/radius.log       inloggningarna
//!     service.pid          pid
//!     error.log            utskrifter från skripten
//! ```
//!
//! Datorns egen FreeRADIUS i `/etc/freeradius` varken läses eller ändras.

use std::net::Ipv4Addr;

use crate::model::{Node, Service, ServiceKind, Topology};

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-radius";
/// `$0` i startskriptet, så att `allow` känner igen det.
pub const START_NAME: &str = "natlabb-radius-start";
/// Den delade hemligheten när fältet är tomt.
pub const DEFAULT_SECRET: &str = "natlabb";

/// Finns FreeRADIUS och openssl (för certifikatet)?
pub fn installed() -> bool {
    std::path::Path::new("/usr/sbin/freeradius").is_file() && crate::deps::find_in_path("openssl").is_some()
}

/// Är `s` en RADIUS-server?
pub fn is_radius(s: &Service) -> bool {
    s.kind == ServiceKind::Radius
}

/// En delad hemlighet: bokstäver, siffror och `. _ -`, högst 64 tecken, så att
/// den kan stå i konfigurationsfilerna utan citattecken.
pub fn secret_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Hemligheten som används: den egna om den är giltig, annars standarden.
pub fn secret_or_default(s: &str) -> &str {
    let s = s.trim();
    if secret_ok(s) { s } else { DEFAULT_SECRET }
}

/// Nodens fasta IPv4-adresser.
pub fn addresses(t: &Topology, n: &Node) -> Vec<Ipv4Addr> {
    t.links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .flat_map(|(me, _)| {
            me.iface
                .addrs
                .iter()
                .chain(me.iface.vlans.iter().flat_map(|v| v.addrs.iter()))
        })
        .filter_map(|a| a.split_once('/').and_then(|(ip, _)| ip.trim().parse().ok()))
        .collect()
}

/// Switcharna som frågar servern på `n`: namn och managementadress.
pub fn clients(t: &Topology, n: &Node) -> Vec<(String, Ipv4Addr)> {
    let mine = addresses(t, n);
    let mut out: Vec<(String, Ipv4Addr)> = Vec::new();
    for sw in &t.nodes {
        let Some(c) = crate::dot1x::config(sw) else {
            continue;
        };
        if mine.contains(&c.server) && !out.iter().any(|x| x.1 == c.address.0) {
            out.push((format!("sw{}", sw.id), c.address.0));
        }
    }
    for (ap, c) in crate::wifi_enterprise::aps(t) {
        let Some(c) = crate::wifi_enterprise::config(c) else {
            continue;
        };
        if mine.contains(&c.server) && !out.iter().any(|x| x.1 == c.address.0) {
            out.push((format!("ap{}", ap.id), c.address.0));
        }
    }
    out
}

/// Routrarna och switcharna som frågar servern på `n` vid inloggning över SSH
/// (`aaa`), med alla sina adresser.
pub fn admin_clients(t: &Topology, n: &Node) -> Vec<(String, Ipv4Addr)> {
    if !n.ns.services.iter().any(is_radius) {
        return Vec::new();
    }
    let mine = addresses(t, n);
    let mut out = Vec::new();
    for device in t.nodes.iter().filter(|d| crate::ssh::active(d)) {
        let asks = device
            .ssh
            .aaa
            .destinations()
            .iter()
            .any(|(a, _, udp)| *udp && mine.contains(a));
        if asks {
            out.extend(
                crate::ssh::addresses(t, device.id)
                    .into_iter()
                    .enumerate()
                    .map(|(i, a)| (format!("aaa{}n{i}", device.id), a)),
            );
        }
    }
    out
}

/// `radiusd.conf`: inloggning med PEAP och MSCHAPv2, och med `admin` (någon
/// användare har en nivå) PAP för administratörer på enheterna. Med `ca` används
/// certifikatet från labbets CA (för trådlöst med Enterprise-skydd).
fn radiusd_conf(d: &str, nac: bool, admin: bool, ca: bool) -> String {
    let (key, cert) = if ca {
        ("tls/web.key", "tls/web.pem")
    } else {
        ("raddb/key.pem", "raddb/cert.pem")
    };
    // Bara när en användare har ett VLAN eller det finns MAC-adresser: det
    // inre svaret ska med ut, och MAC-inloggningen (Call-Check) slås upp.
    let (pap, tunneled, mac, pap_auth) = if nac {
        (
            "  pap {\n  }\n",
            "      use_tunneled_reply = yes\n",
            "    if (&Service-Type == Call-Check) {\n      update reply {\n        &Message-Authenticator := 0x00\n      }\n      files\n      pap\n    }\n",
            "    Auth-Type PAP {\n      pap\n    }\n",
        )
    } else {
        ("", "", "", "")
    };
    // `always reject` finns inte utan distributionens moduler.
    let pap = if admin {
        "  pap {\n  }\n  always reject {\n    rcode = reject\n  }\n"
    } else {
        pap
    };
    let pap_auth = if admin {
        "    Auth-Type PAP {\n      pap\n    }\n"
    } else {
        pap_auth
    };
    // Bara den som har en nivå släpps in på en enhet.
    let device_login = if admin {
        "    if (&User-Password && &Service-Type != Call-Check) {\n      update reply {\n        &Message-Authenticator := 0x00\n      }\n      files\n      if (!&reply:Service-Type) {\n        reject\n      }\n      pap\n    }\n"
    } else {
        ""
    };
    format!(
        "# Nätlabb: RADIUS-server (FreeRADIUS).\n\
         prefix = /usr\n\
         libdir = /usr/lib/freeradius\n\
         raddbdir = {d}/raddb\n\
         logdir = {d}/log\n\
         run_dir = {d}\n\
         db_dir = {d}\n\
         pidfile = {d}/radiusd.pid\n\
         name = radiusd\n\
         correct_escapes = true\n\
         hostname_lookups = no\n\
         log {{\n\
         \x20 destination = files\n\
         \x20 file = {d}/log/radius.log\n\
         \x20 auth = yes\n\
         \x20 auth_badpass = no\n\
         \x20 auth_goodpass = no\n\
         }}\n\
         security {{\n\
         \x20 reject_delay = 1\n\
         \x20 status_server = no\n\
         }}\n\
         $INCLUDE clients.conf\n\
         modules {{\n\
         \x20 mschap {{\n\
         \x20 }}\n\
         {pap}\
         \x20 files {{\n\
         \x20   filename = {d}/raddb/users\n\
         \x20 }}\n\
         \x20 eap {{\n\
         \x20   default_eap_type = peap\n\
         \x20   tls-config tls-common {{\n\
         \x20     private_key_file = {d}/{key}\n\
         \x20     certificate_file = {d}/{cert}\n\
         \x20     tls_min_version = \"1.2\"\n\
         \x20   }}\n\
         \x20   peap {{\n\
         \x20     tls = tls-common\n\
         \x20     default_eap_type = mschapv2\n\
         \x20     virtual_server = inner\n\
         {tunneled}\
         \x20   }}\n\
         \x20   mschapv2 {{\n\
         \x20   }}\n\
         \x20 }}\n\
         }}\n\
         server default {{\n\
         \x20 listen {{\n\
         \x20   type = auth\n\
         \x20   ipaddr = *\n\
         \x20   port = 1812\n\
         \x20 }}\n\
         \x20 authorize {{\n\
         \x20   eap {{\n\
         \x20     ok = return\n\
         \x20   }}\n\
         {mac}\
         {device_login}\
         \x20 }}\n\
         \x20 authenticate {{\n\
         {pap_auth}\
         \x20   eap\n\
         \x20 }}\n\
         }}\n\
         server inner {{\n\
         \x20 authorize {{\n\
         \x20   files\n\
         \x20   mschap\n\
         \x20   eap {{\n\
         \x20     ok = return\n\
         \x20   }}\n\
         \x20 }}\n\
         \x20 authenticate {{\n\
         \x20   Auth-Type MS-CHAP {{\n\
         \x20     mschap\n\
         \x20   }}\n\
         \x20   eap\n\
         \x20 }}\n\
         }}\n"
    )
}

const CLIENTS_HEAD: &str = "# Nätlabb: switcharna i ritningen.\n";

fn client_block(name: &str, ip: Ipv4Addr, secret: &str) -> String {
    format!("client {name} {{\n  ipaddr = {ip}\n  secret = {secret}\n}}\n")
}

/// Är texten en `clients.conf` av planens form? Den läses in i huvudfilen, så
/// något annat än klienter kunde ladda moduler.
fn clients_file_ok(text: &str) -> bool {
    let Some(rest) = text.strip_prefix(CLIENTS_HEAD) else {
        return false;
    };
    let lines: Vec<&str> = rest.lines().collect();
    let mut again = String::new();
    for block in lines.chunks(4) {
        let [name, ip, secret, _] = block else {
            return false;
        };
        let name = name.strip_prefix("client ").and_then(|n| n.strip_suffix(" {"));
        let ip = ip.strip_prefix("  ipaddr = ").and_then(|i| i.parse().ok());
        let secret = secret.strip_prefix("  secret = ").filter(|s| secret_ok(s));
        let (Some(name), Some(ip), Some(secret)) = (name, ip, secret) else {
            return false;
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        again.push_str(&client_block(name, ip, secret));
    }
    again == rest
}

/// Filerna i tjänstekatalogens `raddb/`.
pub fn files(t: &Topology, n: &Node, index: usize) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    let d = crate::services::paths(&n.name, index).dir;
    let secret = secret_or_default(&s.radius_secret);
    let mut clients_conf = String::from(CLIENTS_HEAD);
    // Utan någon klient vägrar FreeRADIUS starta, så noden själv finns alltid.
    let mut all = vec![("local".to_string(), Ipv4Addr::LOCALHOST)];
    all.extend(clients(t, n));
    // En adress får bara stå en gång.
    for (name, ip) in admin_clients(t, n) {
        if !all.iter().any(|c| c.1 == ip) {
            all.push((name, ip));
        }
    }
    for (name, ip) in all {
        clients_conf.push_str(&client_block(&name, ip, secret));
    }
    let mut users = String::from("# Nätlabb: användarna.\n");
    for (name, _, password) in crate::mail::accounts(s) {
        users.push_str(&format!(
            "{name} NT-Password := 0x{}\n",
            crate::fileserver::nt_hash(password)
        ));
        let account = s.accounts.iter().find(|a| a.name.trim() == name);
        let mut reply = vlan_reply(account.and_then(|a| a.vlan));
        if let Some(level) = account.and_then(|a| a.level) {
            let level = level.min(15);
            let service = if level == 15 {
                "Administrative-User"
            } else {
                "NAS-Prompt-User"
            };
            if !reply.is_empty() {
                reply.truncate(reply.trim_end().len());
                reply.push_str(",\n");
            }
            reply.push_str(&format!(
                "\tService-Type := {service},\n\tCisco-AVPair := \"shell:priv-lvl={level}\"\n"
            ));
        }
        users.push_str(&reply);
    }
    // MAC-adresserna: bara tolv hexsiffror och ett kontrollerat tal skrivs.
    for m in s.mac_accounts.iter().take(crate::nac::MAX_MAC_ACCOUNTS) {
        if let Some(mac) = crate::nac::mac_plain(&m.mac) {
            users.push_str(&format!(
                "{mac} Cleartext-Password := \"{mac}\", Service-Type == Call-Check\n"
            ));
            users.push_str(&vlan_reply(m.vlan));
        }
    }
    [
        (
            "radiusd.conf",
            radiusd_conf(
                &d,
                crate::nac::server_uses(s),
                s.accounts.iter().any(|a| a.level.is_some()),
                crate::wifi_enterprise::is_server(t, n.id, index),
            ),
        ),
        ("clients.conf", clients_conf),
        ("users", users),
        // FreeRADIUS kräver en egen ordlista i raddb, även en tom.
        ("dictionary", "# Nätlabb\n".to_string()),
    ]
    .map(|(f, c)| (f.to_string(), c))
    .to_vec()
}

/// Svarsattributen som lägger användaren i `vlan`, för users-filen.
fn vlan_reply(vlan: Option<u16>) -> String {
    match vlan.filter(|v| crate::nac::vlan_ok(*v)) {
        Some(v) => format!(
            "\tTunnel-Type := VLAN,\n\tTunnel-Medium-Type := IEEE-802,\n\
             \tTunnel-Private-Group-Id := \"{v}\"\n"
        ),
        None => String::new(),
    }
}

/// Får `content` (base64) skrivas i filen `name` i `dir`? Huvudfilen och
/// `clients.conf` kan ladda moduler som kör kommandon, så där godtas bara det
/// som planen skriver.
pub fn content_ok(dir: &str, name: &str, content: &str) -> bool {
    let Some(text) = crate::services::unbase64(content) else {
        return false;
    };
    match name {
        "radiusd.conf" => (0..8).any(|x| radiusd_conf(dir, x & 1 != 0, x & 2 != 0, x & 4 != 0) == text),
        "clients.conf" => clients_file_ok(&text),
        _ => true,
    }
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    matches!(name, "radiusd.conf" | "clients.conf" | "users" | "dictionary")
}

/// Det fasta skriptet: skriver filerna (base64-kodade par) och gör ett
/// certifikat åt servern.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en RADIUS-servers filer och certifikat.
set -e
d="$1"
shift
mkdir -p "$d/raddb" "$d/log"
chmod 700 "$d/raddb"
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/raddb/$1"
    chmod 600 "$d/raddb/$1"
    shift 2
done
: > "$d/error.log"
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=natlabb-radius \
    -keyout "$d/raddb/key.pem" -out "$d/raddb/cert.pem" 2>>"$d/error.log"
chmod 600 "$d/raddb/key.pem"
"#
}

/// argv (utan `ip netns exec`) som skriver filerna.
pub fn setup_argv(t: &Topology, n: &Node, index: usize) -> Vec<String> {
    let mut v: Vec<String> = [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
    ]
    .to_vec();
    for (name, content) in files(t, n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// Startskriptet: kör FreeRADIUS och väntar tills porten lyssnar.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en RADIUS-server (FreeRADIUS) i tjänstekatalogen.
set -e
d="$1"
/usr/sbin/freeradius -f -l "$d/log/radius.log" -d "$d/raddb" </dev/null >>"$d/error.log" 2>&1 &
echo $! > "$d/service.pid"
i=0
while ! ss -lunH "sport = :1812" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 600 ] || ! kill -0 "$(cat "$d/service.pid")" 2>/dev/null; then
        echo "Nätlabb: freeradius startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som startar servern.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
    ]
    .to_vec()
}

/// Loggfilerna som liveinfon visar.
pub fn log_paths(dir: &str) -> Vec<(&'static str, String)> {
    vec![
        ("radius.log", format!("{dir}/log/radius.log")),
        ("error.log", format!("{dir}/error.log")),
    ]
}

/// Problem med användare och hemlighet, för `validate`.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = crate::mail::account_problems(s, "användare");
    out.extend(crate::nac::server_problems(s));
    if crate::mail::accounts(s).is_empty() && s.mac_accounts.is_empty() {
        out.push("RADIUS-servern har ingen användare, så ingen kan logga in.".into());
    }
    let secret = s.radius_secret.trim();
    if !secret.is_empty() && !secret_ok(secret) {
        out.push(format!(
            "Den delade hemligheten får bara ha bokstäver, siffror och . _ - (högst 64), så \
             \"{DEFAULT_SECRET}\" används."
        ));
    }
    out
}
