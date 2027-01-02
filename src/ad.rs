//! Domänkontrollant i labbet: Active Directory med Samba (`samba`).
//!
//! En domänkontrollant är en vanlig L3-nod med en tjänst av slaget
//! `DomainController` (`ns.services`). Den har domänens namn (realm, t.ex.
//! `labb.test`), NetBIOS-namnet, ett administratörslösenord, användare
//! (`accounts`), grupper (`groups`), organisationsenheter och egna
//! utdelningar (`shares`). Samba kör Kerberos, LDAP, SMB och en egen DNS med
//! domänens SRV- och A-poster.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     data/          visar domändatabasen (binds in från de sparade filerna)
//!     smb.conf       Sambas konfiguration
//!     domain.json    användare och grupper att lägga in (tas bort efter)
//!     log/           samba.log med inloggningarna
//!     service.pid, error.log
//! /var/lib/natlabb/data/<data-id>/ad/
//!     databasen (privat, tillstånd och sysvol) och märket `domain`
//! ```
//!
//! Domänen skapas bara när den saknas eller när domännamnet, NetBIOS-namnet,
//! enhetens namn eller adress har ändrats. Användare, grupper och lösenord
//! läggs in vid varje start, så en ny användare bygger inte om domänen.
//!
//! # Datorns egen Samba rörs inte
//!
//! Allt körs i egna mount- och pid-namnrymder. Datorns `/etc/samba`,
//! `/var/lib/samba` och `/etc/krb5.conf` täcks eller används inte, och
//! tjänsterna lyssnar bara i nodens namnrymd.
//!
//! # Klienter och filservrar
//!
//! En dator är med i domänen när `ns.ad_realm` anger domänen och den har
//! domänkontrollanten som namnserver. Planen skriver då en `krb5.conf` åt den
//! under [`CLIENT_DIR`]. En Samba-filserver med `ad_realm` går med i domänen
//! (`net ads join` och `winbindd`), och utdelningarna styrs av domänens
//! grupper och användare.

use serde::{Deserialize, Serialize};

use crate::model::{Account, LdapGroup, Node, Service, ServiceKind, Topology};

/// `$0` i skripten, så att `allow` känner igen dem.
pub const SETUP_NAME: &str = "natlabb-ad";
pub const START_NAME: &str = "natlabb-ad-start";
pub const CLIENT_NAME: &str = "natlabb-ad-client";
pub const MEMBER_SETUP_NAME: &str = "natlabb-ad-member";
pub const MEMBER_START_NAME: &str = "natlabb-ad-member-start";
pub const LOGIN_NAME: &str = "natlabb-ad-login";
/// Klientdatorernas `krb5.conf` (en mapp per dator).
pub const CLIENT_DIR: &str = "/run/natlabb/ad";
/// Domänen när fältet är tomt.
pub const DEFAULT_REALM: &str = "labb.test";
/// Lösenordet när fältet är tomt. AD kräver tre av fyra teckenslag.
pub const DEFAULT_PASSWORD: &str = "Natlabb123!";
/// Största antalet användare, grupper och organisationsenheter.
pub const MAX_USERS: usize = 30;
pub const MAX_GROUPS: usize = 15;
pub const MAX_OUS: usize = 10;
/// Namn som domänen själv har.
const RESERVED: [&str; 14] = [
    "administrator",
    "guest",
    "krbtgt",
    "root",
    "nobody",
    "users",
    "guests",
    "computers",
    "builtin",
    "administrators",
    "replicator",
    "domaincontrollers",
    "allusers",
    "system",
];

/// Domänkontrollantens egna inställningar. Användare, grupper och utdelningar
/// står i tjänstens vanliga fält.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AdConfig {
    /// Domännamnet (Kerberos realm), t.ex. `labb.test`. Tomt = `labb.test`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub realm: String,
    /// NetBIOS-namnet, t.ex. `LABB`. Tomt = domännamnets första led.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub netbios: String,
    /// Lösenordet för `Administrator`. Tomt = [`DEFAULT_PASSWORD`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub admin_password: String,
    /// Organisationsenheter och vilka användare som ligger i dem.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ous: Vec<LdapGroup>,
}

/// Är `s` en domänkontrollant?
pub fn is_ad(s: &Service) -> bool {
    s.kind == ServiceKind::DomainController
}

/// Inställningarna, eller de förvalda.
pub fn config(s: &Service) -> AdConfig {
    s.ad.as_deref().cloned().unwrap_or_default()
}

fn label_ok(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Ett domännamn: minst två led med gemener, siffror och `-`.
pub fn realm_ok(s: &str) -> bool {
    s.len() <= 64
        && s.contains('.')
        && s.split('.').all(label_ok)
        && s.rsplit('.')
            .next()
            .is_some_and(|l| l.chars().any(|c| c.is_ascii_lowercase()))
}

/// Ett NetBIOS-namn: versaler, siffror och `-`, högst 15 tecken.
pub fn netbios_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
        && s.chars().any(|c| c.is_ascii_uppercase())
}

/// Ett namn på en användare, grupp eller organisationsenhet.
pub fn name_ok(s: &str) -> bool {
    s.len() <= 20 && crate::mail::account_ok(s) && !RESERVED.contains(&s)
}

/// Domännamnet som används.
pub fn realm(s: &Service) -> String {
    let r = config(s).realm.trim().to_ascii_lowercase();
    if realm_ok(&r) { r } else { DEFAULT_REALM.into() }
}

/// NetBIOS-namnet som används.
pub fn netbios(s: &Service) -> String {
    let n = config(s).netbios.trim().to_ascii_uppercase();
    if netbios_ok(&n) {
        return n;
    }
    let first: String = realm(s)
        .split('.')
        .next()
        .unwrap_or("labb")
        .chars()
        .take(15)
        .collect::<String>()
        .to_ascii_uppercase();
    if netbios_ok(&first) { first } else { "LABB".into() }
}

/// Bas-DN för domännamnet.
pub fn base_dn(realm: &str) -> String {
    realm
        .split('.')
        .map(|l| format!("DC={l}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Enhetens namn som värdnamn i domänen.
pub fn host_name(node: &str) -> String {
    let h: String = node
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(15)
        .collect();
    let h = h.trim_matches('-').to_string();
    if h.is_empty() { "dc".into() } else { h }
}

/// Varför Windows-reglerna nekar lösenordet, eller `None` om det går bra.
pub fn password_problem(user: &str, password: &str) -> Option<&'static str> {
    if password.chars().count() < 7 {
        return Some("det är kortare än 7 tecken");
    }
    if password.len() > 128 || password.chars().any(char::is_control) {
        return Some("det är för långt eller har styrtecken");
    }
    let classes = [
        password.chars().any(|c| c.is_lowercase()),
        password.chars().any(|c| c.is_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_alphanumeric()),
    ];
    if classes.iter().filter(|c| **c).count() < 3 {
        return Some("det behöver tre av: små bokstäver, stora bokstäver, siffror, andra tecken");
    }
    if user.len() >= 3 && password.to_ascii_lowercase().contains(&user.to_ascii_lowercase()) {
        return Some("det innehåller användarnamnet");
    }
    None
}

fn password_or_default(p: &str) -> &str {
    if p.is_empty() { DEFAULT_PASSWORD } else { p }
}

/// Administratörslösenordet som används.
pub fn admin_password(s: &Service) -> String {
    password_or_default(&config(s).admin_password).to_string()
}

/// Användarna som skapas: giltigt namn, utan dubbletter och med ett lösenord
/// som domänen godtar.
pub fn users(s: &Service) -> Vec<(&str, &str, &str)> {
    let mut out: Vec<(&str, &str, &str)> = Vec::new();
    for a in &s.accounts {
        let name = a.name.trim();
        let password = password_or_default(&a.password);
        if name_ok(name)
            && out.len() < MAX_USERS
            && !out.iter().any(|x| x.0 == name)
            && password_problem(name, password).is_none()
        {
            out.push((name, a.full_name.trim(), password));
        }
    }
    out
}

/// Grupper eller organisationsenheter med de medlemmar som finns. En grupp får
/// inte heta som en användare (samma namnrymd i domänen).
fn sets<'a>(s: &'a Service, list: &'a [LdapGroup], max: usize) -> Vec<(&'a str, Vec<&'a str>)> {
    let users = users(s);
    let mut out: Vec<(&str, Vec<&str>)> = Vec::new();
    for g in list {
        let name = g.name.trim();
        if !name_ok(name)
            || out.len() >= max
            || out.iter().any(|x| x.0 == name)
            || users.iter().any(|u| u.0 == name)
        {
            continue;
        }
        let mut members = Vec::new();
        for m in &g.members {
            let m = m.trim();
            if users.iter().any(|u| u.0 == m) && !members.contains(&m) {
                members.push(m);
            }
        }
        out.push((name, members));
    }
    out
}

/// Grupperna som skapas.
pub fn groups(s: &Service) -> Vec<(&str, Vec<&str>)> {
    sets(s, &s.groups, MAX_GROUPS)
}

fn ous(s: &Service) -> Vec<(&str, Vec<&str>)> {
    match s.ad.as_deref() {
        Some(a) => sets(s, &a.ous, MAX_OUS),
        None => Vec::new(),
    }
}

/// Finns programmen för en domänkontrollant?
pub fn installed() -> bool {
    ["/usr/sbin/samba", "/usr/bin/samba-tool", "/usr/sbin/winbindd"]
        .iter()
        .all(|p| std::path::Path::new(p).is_file())
}

/// Finns programmen för att gå med i en domän (filserver)?
pub fn member_installed() -> bool {
    ["/usr/sbin/smbd", "/usr/sbin/winbindd", "/usr/bin/net"]
        .iter()
        .all(|p| std::path::Path::new(p).is_file())
        && std::fs::read_dir("/usr/lib").is_ok_and(|d| {
            d.flatten()
                .any(|e| e.path().join("libnss_winbind.so.2").is_file())
        })
}

/// Finns `kinit` (klienterna)?
pub fn client_installed() -> bool {
    ["/usr/bin/kinit", "/usr/bin/kinit.mit"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
}

/// Nodens första IPv4-adress.
pub fn address(t: &Topology, n: &Node) -> Option<std::net::Ipv4Addr> {
    crate::services::node_addr(t, n).and_then(|a| a.split('/').next()?.parse().ok())
}

/// En domän i ritningen.
pub struct Domain<'a> {
    pub node: &'a Node,
    pub service: &'a Service,
    pub realm: String,
    pub netbios: String,
    /// Domänkontrollantens värdnamn, utan domänen.
    pub host: String,
    pub address: Option<std::net::Ipv4Addr>,
}

impl Domain<'_> {
    /// Domänkontrollantens fullständiga namn.
    pub fn fqdn(&self) -> String {
        format!("{}.{}", self.host, self.realm)
    }
}

/// Ritningens domäner, en per domänkontrollant.
pub fn domains(t: &Topology) -> Vec<Domain<'_>> {
    t.nodes
        .iter()
        .flat_map(|n| {
            n.ns.services.iter().filter(|s| is_ad(s)).map(move |s| Domain {
                node: n,
                service: s,
                realm: realm(s),
                netbios: netbios(s),
                host: host_name(&n.name),
                address: address(t, n),
            })
        })
        .collect()
}

/// Det som gör varje domän till just den: namnen och adressen.
pub fn identities(t: &Topology) -> Vec<String> {
    domains(t)
        .iter()
        .map(|d| identity(d.service, &d.host, d.address))
        .collect()
}

/// Domänen med namnet `realm` (den första om flera).
pub fn find<'a>(t: &'a Topology, realm: &str) -> Option<Domain<'a>> {
    let r = realm.trim().to_ascii_lowercase();
    domains(t).into_iter().find(|d| d.realm == r)
}

/// `krb5.conf` för en dator eller filserver i domänen. KDC hittas med DNS, så
/// namnservern måste vara domänkontrollanten.
pub fn krb5_conf(realm: &str) -> String {
    let upper = realm.to_ascii_uppercase();
    format!(
        "# Nätlabb: Kerberos för domänen {realm}.\n\
         [libdefaults]\n\
         default_realm = {upper}\n\
         dns_lookup_realm = false\n\
         dns_lookup_kdc = true\n\
         rdns = false\n\
         [domain_realm]\n\
         .{realm} = {upper}\n\
         {realm} = {upper}\n"
    )
}

/// `[namn]`-avsnitt för utdelningar i en domän. `users` och `groups` är de som
/// finns i domänen; ett namn i listan som inte är något av dem hoppas över.
fn share_sections(
    s: &Service,
    netbios: &str,
    users: &[&str],
    groups: &[&str],
    path: &dyn Fn(&str) -> String,
) -> String {
    let mut c = String::new();
    for sh in crate::fileserver::shares(s) {
        let name = sh.name.trim();
        let allowed: Vec<String> = sh
            .users
            .iter()
            .filter_map(|u| {
                let u = u.trim();
                if groups.contains(&u) {
                    Some(format!("@\"{netbios}\\{u}\""))
                } else if users.contains(&u) {
                    Some(format!("\"{netbios}\\{u}\""))
                } else {
                    None
                }
            })
            .collect();
        c.push_str(&format!(
            "[{name}]\n\
             path = {}\n\
             read only = {}\n\
             guest ok = no\n\
             force user = nobody\n\
             force group = nogroup\n\
             create mask = 0660\n\
             directory mask = 0770\n",
            path(name),
            if sh.read_only { "yes" } else { "no" }
        ));
        if !sh.users.is_empty() && allowed.is_empty() {
            c.push_str("available = no\n");
        } else if !allowed.is_empty() {
            c.push_str(&format!("valid users = {}\n", allowed.join(" ")));
        }
    }
    c
}

fn hosts_allow(s: &Service) -> String {
    let nets = crate::postgres::networks(s);
    if nets.is_empty() {
        String::new()
    } else {
        format!("hosts allow = 127.0.0.1 {}\nhosts deny = ALL\n", nets.join(" "))
    }
}

/// `smb.conf` för domänkontrollanten i katalogen `d`.
fn dc_conf(s: &Service, host: &str, d: &str) -> String {
    let realm = realm(s);
    let nb = netbios(s);
    let forwarders: Vec<String> = s
        .forwarders
        .iter()
        .filter_map(|f| f.trim().parse::<std::net::IpAddr>().ok())
        .map(|a| a.to_string())
        .collect();
    let forwarder = if forwarders.is_empty() {
        String::new()
    } else {
        format!("dns forwarder = {}\n", forwarders.join(" "))
    };
    let mut c = format!(
        "# Nätlabb: domänkontrollant (Samba AD).\n\
         [global]\n\
         server role = active directory domain controller\n\
         realm = {}\n\
         workgroup = {nb}\n\
         netbios name = {}\n\
         private dir = {d}/data/private\n\
         state directory = {d}/data/state\n\
         cache directory = {d}/data/cache\n\
         lock directory = {d}/lock\n\
         pid directory = {d}/pid\n\
         ncalrpc dir = {d}/ncalrpc\n\
         log file = {d}/log/samba.log\n\
         log level = 1 auth_audit:3\n\
         max log size = 1000\n\
         server services = s3fs, rpc, ldap, cldap, kdc, winbindd, dns\n\
         disable netbios = yes\n\
         tls enabled = no\n\
         load printers = no\n\
         printing = bsd\n\
         printcap name = /dev/null\n\
         disable spoolss = yes\n\
         multicast dns register = no\n\
         {forwarder}",
        realm.to_ascii_uppercase(),
        host.to_ascii_uppercase(),
    );
    c.push_str(&hosts_allow(s));
    c.push_str(&format!(
        "[sysvol]\npath = {d}/data/state/sysvol\nread only = no\n\
         [netlogon]\npath = {d}/data/state/sysvol/{realm}/scripts\nread only = no\n"
    ));
    let users: Vec<&str> = users(s).iter().map(|u| u.0).collect();
    let groups: Vec<&str> = groups(s).iter().map(|g| g.0).collect();
    c.push_str(&share_sections(s, &nb, &users, &groups, &|n| {
        format!("{d}/shares/{n}")
    }));
    c
}

/// `smb.conf` för en filserver som är medlem i domänen `dom`.
pub fn member_conf(s: &Service, node: &str, dom: &Domain, d: &str) -> String {
    let mut c = format!(
        "# Nätlabb: filserver i domänen.\n\
         [global]\n\
         security = ads\n\
         realm = {}\n\
         workgroup = {}\n\
         netbios name = {}\n\
         private dir = {d}/private\n\
         state directory = {d}/state\n\
         lock directory = {d}/lock\n\
         cache directory = {d}/cache\n\
         pid directory = {d}/pid\n\
         ncalrpc dir = {d}/ncalrpc\n\
         log file = {d}/log/smbd.log\n\
         log level = 1 auth_audit:3\n\
         max log size = 1000\n\
         disable netbios = yes\n\
         smb ports = 445\n\
         server min protocol = SMB2\n\
         idmap config * : backend = tdb\n\
         idmap config * : range = 3000-7999\n\
         idmap config {} : backend = rid\n\
         idmap config {} : range = 10000-19999\n\
         load printers = no\n\
         printing = bsd\n\
         printcap name = /dev/null\n\
         disable spoolss = yes\n\
         map to guest = never\n\
         multicast dns register = no\n",
        dom.realm.to_ascii_uppercase(),
        dom.netbios,
        host_name(node).to_ascii_uppercase(),
        dom.netbios,
        dom.netbios,
    );
    c.push_str(&hosts_allow(s));
    let users: Vec<&str> = users(dom.service).iter().map(|u| u.0).collect();
    let groups: Vec<&str> = groups(dom.service).iter().map(|g| g.0).collect();
    c.push_str(&share_sections(s, &dom.netbios, &users, &groups, &|n| {
        format!("{d}/shares/{n}")
    }));
    c
}

/// Användarna, grupperna och organisationsenheterna som JSON till
/// `APPLY`-koden.
fn domain_json(s: &Service, hosts: &[(String, std::net::Ipv4Addr)]) -> String {
    let list = |v: Vec<(&str, Vec<&str>)>| -> Vec<serde_json::Value> {
        v.into_iter()
            .map(|(name, members)| serde_json::json!({ "name": name, "members": members }))
            .collect()
    };
    let users: Vec<serde_json::Value> = users(s)
        .into_iter()
        .map(|(name, full, password)| {
            let full: String = full.chars().filter(|c| !c.is_control()).take(64).collect();
            serde_json::json!({ "name": name, "full": full, "password": password })
        })
        .collect();
    serde_json::json!({
        "admin": admin_password(s),
        "users": users,
        "groups": list(groups(s)),
        "ous": list(ous(s)),
        "zone": realm(s),
        "hosts": hosts
            .iter()
            .map(|(name, address)| serde_json::json!({ "name": name, "address": address.to_string() }))
            .collect::<Vec<_>>(),
    })
    .to_string()
}

/// Datorerna och filservrarna i domänen med adress: de får en A-post i
/// domänens DNS.
pub fn dns_hosts(t: &Topology, realm: &str) -> Vec<(String, std::net::Ipv4Addr)> {
    let mut out: Vec<(String, std::net::Ipv4Addr)> = Vec::new();
    for n in &t.nodes {
        let member = (is_client(n) && n.ns.ad_realm.trim().eq_ignore_ascii_case(realm))
            || n.ns
                .services
                .iter()
                .any(|s| is_member(s) && s.ad_realm.trim().eq_ignore_ascii_case(realm));
        if !member {
            continue;
        }
        let name = host_name(&n.name);
        if let Some(a) = address(t, n)
            && !out.iter().any(|x| x.0 == name)
        {
            out.push((name, a));
        }
    }
    out
}

/// Märket som avgör om domänen måste byggas om.
fn identity(s: &Service, host: &str, address: Option<std::net::Ipv4Addr>) -> String {
    format!(
        "{} {} {} {}",
        realm(s),
        netbios(s),
        host,
        address.map_or_else(|| "-".into(), |a| a.to_string())
    )
}

/// Filerna för domänkontrollanten.
fn files(t: &Topology, n: &Node, index: usize) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    let d = crate::services::paths(&n.name, index).dir;
    let host = host_name(&n.name);
    let mut out = vec![
        ("smb.conf".to_string(), dc_conf(s, &host, &d)),
        (
            "domain.json".to_string(),
            domain_json(s, &dns_hosts(t, &realm(s))),
        ),
        ("identity".to_string(), identity(s, &host, address(t, n))),
    ];
    for sh in crate::fileserver::shares(s) {
        out.push((
            format!("share.{}", sh.name.trim()),
            format!("Utdelningen {} på {}.\n", sh.name.trim(), n.name),
        ));
    }
    out
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    matches!(name, "smb.conf" | "domain.json" | "identity")
        || name
            .strip_prefix("share.")
            .is_some_and(crate::fileserver::share_ok)
}

/// Det fasta skriptet: skriver filerna och skapar domänens mapp bland de
/// sparade filerna.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en domänkontrollants filer.
set -e
d="$1"
p="$2"
name="$3"
shift 3
no_link() {
    if [ -L "$1" ]; then echo "Nätlabb: $1 är en symbolisk länk" >&2; exit 1; fi
}
mkdir -p "$d/data" "$d/lock" "$d/pid" "$d/ncalrpc" "$d/log" "$d/shares"
chmod 755 "$d" "$d/shares"
for x in /var/lib/natlabb /var/lib/natlabb/data "${p%/*}" "$p" "$p/shares"; do
    no_link "$x"
done
mkdir -p -m 755 /var/lib/natlabb
mkdir -p -m 700 /var/lib/natlabb/data
(umask 077; mkdir -p "$p/shares")
# Domänens mapp ska kunna läsas av Sambas egna processer.
chmod 755 "$p" "$p/shares"
printf '%s\n%s\n' "$name" "$d" > "$p/namn"
printf '%s' "$p" > "$d/source"
while [ "$#" -ge 2 ]; do
    case "$1" in
    share.*)
        s="$p/shares/${1#share.}"
        no_link "$s"
        if [ ! -d "$s" ]; then
            mkdir "$s"
            printf '%s' "$2" | base64 -d > "$s/LASMIG.txt"
            chown nobody:nogroup "$s/LASMIG.txt"
            chmod 644 "$s/LASMIG.txt"
        fi
        chown nobody:nogroup "$s"
        chmod 770 "$s"
        ;;
    domain.json)
        (umask 077; printf '%s' "$2" | base64 -d > "$d/domain.json")
        ;;
    *)
        printf '%s' "$2" | base64 -d > "$d/$1"
        chmod 644 "$d/$1"
        ;;
    esac
    shift 2
done
: > "$d/error.log"
"#
}

/// argv (utan `ip netns exec`) som skriver filerna. `lab` är labbets nyckel.
pub fn setup_argv(t: &Topology, n: &Node, index: usize, lab: &str) -> Vec<String> {
    let mut v: Vec<String> = [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
        crate::svcdata::dir(&n.ns.services[index], lab, &n.name).unwrap_or_default(),
        crate::svcdata::label(lab, &n.name),
    ]
    .to_vec();
    for (name, content) in files(t, n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// Startskriptet: skapar domänen när den saknas, lägger in användare och
/// grupper och startar `samba` i egna mount- och pid-namnrymder.
///
/// Lösenorden kommer aldrig på en kommandorad: domänen skapas med ett
/// slumpat administratörslösenord, och Python-koden här sätter de riktiga
/// direkt i databasen ur `domain.json`.
pub fn start_script() -> &'static str {
    static SCRIPT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SCRIPT.get_or_init(|| START.replace("@APPLY@\n", APPLY))
}

/// Tidsgränsen för skripten som startar domänen och filservern i den: att skapa
/// en domän tar minuter på en långsam dator.
pub fn timeout_secs(name: &str) -> Option<u64> {
    match name {
        START_NAME => Some(960),
        MEMBER_START_NAME => Some(400),
        _ => None,
    }
}

/// Startskriptet utan Python-koden, som sätts in vid `@APPLY@`. Den skrivs till
/// en fil i tjänstekatalogen i stället för att skickas som argument.
const START: &str = r#"#!/bin/sh
# Nätlabb: startar en domänkontrollant (Samba AD) i tjänstekatalogen.
set -e
d="$1"
rm -f "$d/service.pid"
cat > "$d/apply.py" <<'NATLABB_PY'
@APPLY@
NATLABB_PY
# setsid: Samba skickar SIGTERM till hela sin processgrupp när den stoppas.
unshare -m -p -f --propagation private setsid sh -c '
set -e
read -r pid rest < /proc/self/stat
mount -t proc proc /proc
echo "$pid" > "$1/service.pid"
mount --bind "$(cat "$1/source")" "$1/data"
mount --bind "$1/data/shares" "$1/shares"
for m in /var/lib/samba /var/cache/samba /run/samba /var/log/samba /run/dbus /etc/samba; do
    case "$m" in /run/samba) mkdir -p "$m" ;; esac
    if [ -d "$m" ]; then mount -t tmpfs tmpfs "$m"; fi
done
# Sambas Python-moduler hör till systemets Python.
py=/usr/bin/python3
if ! "$py" -I -c "import samba" 2>/dev/null; then
    for p in /usr/bin/python3.[0-9] /usr/bin/python3.[0-9][0-9]; do
        if "$p" -I -c "import samba" 2>/dev/null; then
            mount --bind "$p" /usr/bin/python3
            break
        fi
    done
fi
export KRB5_CONFIG="$1/data/private/krb5.conf"
read -r realm netbios host address < "$1/identity" || true
if [ ! -f "$1/data/private/sam.ldb" ] || ! cmp -s "$1/identity" "$1/data/domain"; then
    rm -rf "$1/data/private" "$1/data/state" "$1/data/cache" "$1/data/etc" "$1/data/bind-dns" "$1/data/domain" "$1/data/managed.json"
    set -- "$1" "$realm" "$netbios" "$host" "$address"
    ip=""
    [ "$5" = - ] || ip="--host-ip=$5"
    (umask 077; "$py" -I /usr/bin/samba-tool domain provision --targetdir="$1/data" \
        --realm="$2" --domain="$3" --host-name="$4" $ip --server-role=dc \
        --dns-backend=SAMBA_INTERNAL --base-schema=2008_R2 --use-rfc2307 >"$1/log/provision.log" 2>&1) || {
        grep -iv password "$1/log/provision.log" | tail -n 20 >&2
        echo "Nätlabb: domänen kunde inte skapas" >&2
        exit 1
    }
    rm -f "$1/log/provision.log"
    rm -rf "$1/data/etc"
    cp "$1/identity" "$1/data/domain"
fi
if [ -f "$1/domain.json" ]; then
    "$py" -I "$1/apply.py" "$1/smb.conf" "$1/data/private/sam.ldb" "$1/domain.json" "$1/data/managed.json"
    rm -f "$1/domain.json"
fi
exec /usr/sbin/samba -F --no-process-group -s "$1/smb.conf"
' natlabb-ad-ns "$d" </dev/null >>"$d/error.log" 2>&1 &
up() {
    for port in 53 88 389 445; do
        ss -ltnH "sport = :$port" | grep -q . || return 1
    done
}
i=0
# Att skapa en domän tar tid på en långsam dator.
while ! up; do
    i=$((i + 1))
    if [ "$i" -ge 9000 ] || { [ "$i" -ge 50 ] && ! pkill -0 -F "$d/service.pid" 2>/dev/null; }; then
        echo "Nätlabb: samba startade inte" >>"$d/error.log"
        tail -n 20 "$d/error.log" >&2
        exit 1
    fi
    sleep 0.1
done
"#;

/// Python-koden som lägger in användarna, grupperna och lösenorden i
/// databasen. Den får aldrig skriva ut ett lösenord.
const APPLY: &str = r#"import json, sys, ldb
from samba.samdb import SamDB
from samba.auth import system_session
from samba.param import LoadParm

lp = LoadParm()
lp.load(sys.argv[1])
db = SamDB(url=sys.argv[2], session_info=system_session(), lp=lp)
cfg = json.load(open(sys.argv[3]))
try:
    old = json.load(open(sys.argv[4]))
except (OSError, ValueError):
    old = {"users": [], "groups": [], "ous": []}
base = db.domain_dn()


def find(name):
    r = db.search(base, scope=ldb.SCOPE_SUBTREE, attrs=["member"],
                  expression="(sAMAccountName=%s)" % ldb.binary_encode(name))
    return r[0] if len(r) else None


def note(what, e):
    text = "Nätlabb: %s: %s" % (what, type(e).__name__)
    if isinstance(e, ldb.LdbError):
        text += " %s" % e.args[0]
    print(text, file=sys.stderr, flush=True)


def password(name, value):
    try:
        db.setpassword("(sAMAccountName=%s)" % ldb.binary_encode(name), value,
                       force_change_at_next_login=False)
    except Exception as e:
        note("lösenordet för " + name, e)


def replace(dn, attr, value):
    m = ldb.Message()
    m.dn = dn
    m[attr] = ldb.MessageElement(value, ldb.FLAG_MOD_REPLACE, attr)
    db.modify(m)


# Lösenorden ska inte gå ut efter 42 dagar i ett labb.
replace(ldb.Dn(db, base), "maxPwdAge", "-9223372036854775808")
password("Administrator", cfg["admin"])

wanted = [u["name"] for u in cfg["users"]]
for name in old["users"]:
    if name not in wanted and find(name) is not None:
        db.deleteuser(name)
for u in cfg["users"]:
    name = u["name"]
    try:
        if find(name) is None:
            db.newuser(name, u["password"])
        else:
            password(name, u["password"])
        if u["full"]:
            replace(find(name).dn, "displayName", u["full"])
    except Exception as e:
        note("användaren " + name, e)

groups = [g["name"] for g in cfg["groups"]]
for name in old["groups"]:
    if name not in groups and find(name) is not None:
        db.deletegroup(name)
for g in cfg["groups"]:
    name = g["name"]
    try:
        if find(name) is None:
            db.newgroup(name)
        entry = find(name)
        now = []
        for dn in entry.get("member", []):
            r = db.search(dn.decode(), scope=ldb.SCOPE_BASE, attrs=["sAMAccountName"])
            if len(r):
                now.append(str(r[0]["sAMAccountName"][0]))
        add = [m for m in g["members"] if m not in now]
        gone = [m for m in now if m not in g["members"]]
        if add:
            db.add_remove_group_members(name, add, add_members_operation=True)
        if gone:
            db.add_remove_group_members(name, gone, add_members_operation=False)
    except Exception as e:
        note("gruppen " + name, e)

placed = {}
for o in cfg["ous"]:
    dn = "OU=%s,%s" % (o["name"], base)
    try:
        db.search(dn, scope=ldb.SCOPE_BASE, attrs=[])
    except ldb.LdbError:
        db.create_ou(dn)
    for m in o["members"]:
        placed[m] = dn
for name in wanted:
    entry = find(name)
    if entry is None:
        continue
    parent = str(entry.dn).split(",", 1)[1]
    target = placed.get(name, "CN=Users," + base)
    if parent.lower() != target.lower():
        try:
            db.rename(entry.dn, "%s,%s" % (str(entry.dn).split(",", 1)[0], target))
        except Exception as e:
            note("flytten av " + name, e)
ous = [o["name"] for o in cfg["ous"]]
for name in old["ous"]:
    if name not in ous:
        try:
            db.delete("OU=%s,%s" % (name, base))
        except ldb.LdbError:
            pass

# Medlemmarnas namn i domänens DNS.
from samba.provision.sambadns import add_host_record

container = "DC=%s,CN=MicrosoftDNS,DC=DomainDnsZones,%s" % (cfg["zone"], base)
names = [h["name"] for h in cfg["hosts"]]
for name in old.get("hosts", []) + names:
    try:
        db.delete("DC=%s,%s" % (name, container))
    except ldb.LdbError:
        pass
for h in cfg["hosts"]:
    try:
        add_host_record(db, container, "DC=" + h["name"], h["address"], None)
    except Exception as e:
        note("DNS-namnet " + h["name"], e)

with open(sys.argv[4], "w") as f:
    json.dump({"users": wanted, "groups": groups, "ous": ous, "hosts": names}, f)
"#;

/// argv (utan `ip netns exec`) som startar domänkontrollanten.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    [
        "sh",
        "-c",
        start_script(),
        START_NAME,
        &crate::services::paths(&n.name, index).dir,
    ]
    .map(String::from)
    .to_vec()
}

/// Skriptet som skriver en dators `krb5.conf`.
pub fn client_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: Kerberos-inställningarna för en dator i domänen.
set -e
d="$1"
mkdir -p "$d"
chmod 755 /run/natlabb "${d%/*}" "$d" 2>/dev/null || true
printf '%s' "$2" | base64 -d > "$d/krb5.conf"
chmod 644 "$d/krb5.conf"
"#
}

/// Mappen för datorns Kerberos-filer.
pub fn client_dir(node: &str) -> String {
    format!("{CLIENT_DIR}/{node}")
}

/// argv som skriver en dators `krb5.conf`, om den är med i en känd domän.
pub fn client_argv(t: &Topology, n: &Node) -> Option<Vec<String>> {
    if !is_client(n) {
        return None;
    }
    let dom = find(t, &n.ns.ad_realm)?;
    Some(
        [
            "sh",
            "-c",
            client_script(),
            CLIENT_NAME,
            &client_dir(&n.name),
            &crate::services::base64(&krb5_conf(&dom.realm)),
        ]
        .map(String::from)
        .to_vec(),
    )
}

/// Är noden en dator (inte en filserver) som är med i en domän?
pub fn is_client(n: &Node) -> bool {
    !n.ns.ad_realm.trim().is_empty() && n.creates_netns()
}

/// Skriptet som skriver en medlemsservers Kerberos-filer och det lösenord
/// den går med i domänen med.
pub fn member_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: det en filserver behöver för att gå med i domänen.
set -e
d="$1"
mkdir -p "$d"
printf '%s' "$2" | base64 -d > "$d/krb5.conf"
printf '%s' "$3" | base64 -d > "$d/resolv.conf"
chmod 644 "$d/krb5.conf" "$d/resolv.conf"
(umask 077; printf '%s' "$4" | base64 -d > "$d/join")
"#
}

/// argv som skriver medlemsserverns filer.
pub fn member_setup_argv(n: &Node, index: usize, dom: &Domain) -> Vec<String> {
    let resolv = format!(
        "nameserver {}\nsearch {}\n",
        dom.address.map_or_else(String::new, |a| a.to_string()),
        dom.realm
    );
    [
        "sh".to_string(),
        "-c".to_string(),
        member_setup_script().to_string(),
        MEMBER_SETUP_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
        crate::services::base64(&krb5_conf(&dom.realm)),
        crate::services::base64(&resolv),
        crate::services::base64(&admin_password(dom.service)),
    ]
    .to_vec()
}

/// Startskriptet för en filserver i domänen.
pub fn member_start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: går med i domänen och startar en filserver (winbindd och smbd).
set -e
d="$1"
rm -f "$d/service.pid"
# setsid: Samba skickar SIGTERM till hela sin processgrupp när den stoppas.
unshare -m -p -f --propagation private setsid sh -c '
set -e
read -r pid rest < /proc/self/stat
mount -t proc proc /proc
echo "$pid" > "$1/service.pid"
mount --bind "$(cat "$1/data")/shares" "$1/shares"
for m in /var/lib/samba /var/cache/samba /run/samba /var/log/samba /run/dbus /etc/samba; do
    case "$m" in /run/samba) mkdir -p "$m" ;; esac
    if [ -d "$m" ]; then mount -t tmpfs tmpfs "$m"; fi
done
sed "s/^\(passwd\|group\):.*/\1: files winbind/" /etc/nsswitch.conf > "$1/nsswitch.conf"
mount --bind "$1/nsswitch.conf" /etc/nsswitch.conf
mount --bind "$1/resolv.conf" /etc/resolv.conf
export KRB5_CONFIG="$1/krb5.conf"
i=0
while ! PASSWD_FD=3 net ads join -s "$1/smb.conf" -U Administrator --no-dns-updates 3<"$1/join"; do
    i=$((i + 1))
    if [ "$i" -ge 10 ]; then
        echo "Nätlabb: filservern kunde inte gå med i domänen" >&2
        rm -f "$1/join"
        exit 1
    fi
    sleep 3
done
rm -f "$1/join"
winbindd -F -s "$1/smb.conf" --no-process-group &
i=0
while ! wbinfo -t >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 300 ]; then
        echo "Nätlabb: winbindd når inte domänen" >&2
        exit 1
    fi
    sleep 0.2
done
exec /usr/sbin/smbd -F --no-process-group -s "$1/smb.conf"
' natlabb-ad-member-ns "$d" </dev/null >>"$d/error.log" 2>&1 &
i=0
while ! ss -ltnH "sport = :445" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 6000 ] || { [ "$i" -ge 50 ] && ! pkill -0 -F "$d/service.pid" 2>/dev/null; }; then
        echo "Nätlabb: filservern i domänen startade inte" >>"$d/error.log"
        tail -n 20 "$d/error.log" >&2
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som går med i domänen och startar filservern.
pub fn member_start_argv(n: &Node, index: usize) -> Vec<String> {
    [
        "sh",
        "-c",
        member_start_script(),
        MEMBER_START_NAME,
        &crate::services::paths(&n.name, index).dir,
    ]
    .map(String::from)
    .to_vec()
}

/// Inloggningsprovet: en biljett med `kinit`, och användarens grupper med
/// biljetten. Lösenordet går in på standard in.
pub fn login_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: provar en inloggning i domänen från en dator.
d="$1"
user="$2"
realm="$3"
server="$4"
t=$(mktemp -d) || exit 1
trap 'rm -rf "$t"' EXIT
export KRB5_CONFIG="$d/krb5.conf" KRB5CCNAME="FILE:$t/cc" LC_ALL=C
printf '[global]\nrealm = %s\nworkgroup = LABB\n' "$realm" > "$t/smb.conf"
if ! printf '%s' "$5" | base64 -d | kinit "$user@$realm" >/dev/null 2>"$t/err"; then
    echo "FEL $(tail -n 1 "$t/err")"
    exit 1
fi
echo "BILJETT $(klist 2>/dev/null | grep -m1 krbtgt | awk '{print $3, $4}')"
# `net` läser inte biljetten, och dess Kerberos-inloggning mot LDAP går inte, så
# grupperna läses med lösenordet på standard in (PASSWD_FD, NTLM med signering).
# Att lösenordet ger en biljett har `kinit` redan visat.
printf '%s' "$5" | base64 -d | PASSWD_FD=0 net ads search -s "$t/smb.conf" --use-kerberos=off \
    -S "$server" -U "$user" "(sAMAccountName=$user)" memberOf 2>"$t/err" | sed -n 's/^memberOf: CN=\([^,]*\),.*/GRUPP \1/p'
[ ! -s "$t/err" ] || echo "FEL $(tail -n 1 "$t/err")"
"#
}

/// argv (utan `ip netns exec`) för inloggningsprovet från datorn `pc`.
pub fn login_argv(pc: &str, dom: &Domain, user: &str, password: &str) -> Vec<String> {
    [
        "sh",
        "-c",
        login_script(),
        LOGIN_NAME,
        &client_dir(pc),
        user,
        &dom.realm.to_ascii_uppercase(),
        &dom.fqdn(),
        &crate::services::base64(password),
    ]
    .map(String::from)
    .to_vec()
}

/// Resultatet av ett inloggningsprov.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Login {
    pub user: String,
    pub client: String,
    pub ok: bool,
    /// När biljetten går ut.
    pub expires: String,
    pub groups: Vec<String>,
    pub error: String,
}

/// Tolkar utskriften från [`login_argv`].
pub fn parse_login(user: &str, client: &str, code_ok: bool, out: &str, err: &str) -> Login {
    let mut l = Login {
        user: user.to_string(),
        client: client.to_string(),
        ok: false,
        expires: String::new(),
        groups: Vec::new(),
        error: String::new(),
    };
    for line in out.lines() {
        if let Some(x) = line.strip_prefix("BILJETT ") {
            l.ok = code_ok;
            l.expires = x.trim().to_string();
        } else if let Some(x) = line.strip_prefix("GRUPP ") {
            l.groups.push(x.trim().to_string());
        } else if let Some(x) = line.strip_prefix("FEL ") {
            l.error = x.trim().to_string();
        }
    }
    if !l.ok && l.error.is_empty() {
        l.error = err.lines().last().unwrap_or("inget svar").trim().to_string();
    }
    l
}

impl Login {
    /// En rad att visa.
    pub fn line(&self) -> String {
        let (user, client) = (&self.user, &self.client);
        if !self.ok {
            return format!("{user} från {client}: inloggningen nekades. {}", self.error);
        }
        let groups = if self.groups.is_empty() {
            "-".to_string()
        } else {
            self.groups.join(", ")
        };
        format!("{user} från {client}: biljett fick, grupper: {groups}")
    }
}

/// Provar att `user` loggar in från datorn `client` (namn). Tomt lösenord =
/// det som står i ritningen.
pub fn login(
    t: &Topology,
    client: &str,
    user: &str,
    password: &str,
    run: &crate::speedtest::Runner,
) -> Result<Login, String> {
    let pc = t
        .nodes
        .iter()
        .find(|n| n.name == client && is_client(n))
        .ok_or_else(|| format!("{client} är inte en dator i en domän."))?;
    let dom = find(t, &pc.ns.ad_realm)
        .ok_or_else(|| format!("Det finns ingen domänkontrollant för {}.", pc.ns.ad_realm))?;
    if !name_ok(user) && user != "administrator" {
        return Err(format!("{user} är inget giltigt användarnamn."));
    }
    let configured = users(dom.service)
        .into_iter()
        .find(|u| u.0 == user)
        .map(|u| u.2.to_string());
    let password = if !password.is_empty() {
        password.to_string()
    } else if user == "administrator" {
        admin_password(dom.service)
    } else {
        configured.ok_or_else(|| format!("Det finns ingen användare {user} i domänen."))?
    };
    let mut argv = vec!["ip".to_string(), "netns".into(), "exec".into()];
    argv.push(pc.netns().unwrap_or(&pc.name).to_string());
    argv.extend(login_argv(&pc.name, &dom, user, &password));
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let o = run(&argv, std::time::Duration::from_secs(60), &cancel);
    Ok(parse_login(user, client, o.code == Some(0), &o.stdout, &o.stderr))
}

/// En inloggning ur domänkontrollantens logg.
#[derive(Clone, Debug, PartialEq)]
pub struct Auth {
    pub user: String,
    pub ok: bool,
    pub time: String,
}

/// De senaste inloggningarna ur `samba.log` (`auth_audit`), nyast sist. Högst
/// `max`. Datorkontonas inloggningar räknas inte.
pub fn recent_logins(log: &str, max: usize) -> Vec<Auth> {
    let mut out: Vec<Auth> = Vec::new();
    for line in log.lines().filter(|l| l.contains("Auth: [")) {
        let Some(user) = line
            .split_once(" user [")
            .and_then(|(_, r)| r.split_once("]\\["))
            .and_then(|(_, r)| r.split_once(']'))
            .map(|x| x.0.to_string())
        else {
            continue;
        };
        let user = user.split('@').next().unwrap_or("").to_string();
        if user.is_empty() || user.ends_with('$') || !user.is_ascii() {
            continue;
        }
        let ok = line.contains("status [NT_STATUS_OK]");
        let time = line
            .split_once(" at [")
            .and_then(|(_, r)| r.split_once(']'))
            .map_or_else(String::new, |x| x.0.chars().take(40).collect());
        let auth = Auth { user, ok, time };
        if out.last() != Some(&auth) {
            out.push(auth);
        }
    }
    out.split_off(out.len().saturating_sub(max))
}

/// Loggfilerna liveinfon visar.
pub fn log_paths(dir: &str) -> Vec<(&'static str, String)> {
    vec![
        ("samba.log", format!("{dir}/log/samba.log")),
        ("error.log", format!("{dir}/error.log")),
    ]
}

fn account_problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for a in &s.accounts {
        let name = a.name.trim();
        if !name_ok(name) {
            out.push(format!(
                "\"{name}\" går inte att använda som användarnamn (gemener, siffror och . _ -, högst \
                 20 tecken, inte ett inbyggt namn), så den hoppas över."
            ));
            continue;
        }
        if seen.contains(&name) {
            out.push(format!(
                "Det finns två användare \"{name}\"; bara den första används."
            ));
        }
        seen.push(name);
        if let Some(why) = password_problem(name, password_or_default(&a.password)) {
            out.push(format!(
                "Lösenordet för {name} godtas inte av domänen: {why}. Användaren skapas inte."
            ));
        }
    }
    if s.accounts.len() > MAX_USERS {
        out.push(format!(
            "Högst {MAX_USERS} användare används; resten hoppas över."
        ));
    }
    out
}

/// Problem med domänens namn, lösenord, användare och grupper, för `validate`.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let c = config(s);
    let r = c.realm.trim().to_ascii_lowercase();
    if !r.is_empty() && !realm_ok(&r) {
        out.push(format!(
            "\"{}\" är inget giltigt domännamn (t.ex. labb.test), så {DEFAULT_REALM} används.",
            c.realm.trim()
        ));
    }
    if r.ends_with(".local") {
        out.push("Domännamn som slutar på .local krockar med mDNS. Använd t.ex. .test.".into());
    }
    let n = c.netbios.trim().to_ascii_uppercase();
    if !n.is_empty() && !netbios_ok(&n) {
        out.push(format!(
            "NetBIOS-namnet \"{n}\" är inte giltigt (högst 15 tecken: A-Z, 0-9 och -)."
        ));
    }
    if !c.admin_password.is_empty()
        && let Some(why) = password_problem("administrator", &c.admin_password)
    {
        out.push(format!(
            "Administratörens lösenord godtas inte av domänen: {why}. Domänen startar inte."
        ));
    }
    out.extend(account_problems(s));
    let users = users(s);
    for (what, list) in [("Gruppen", s.groups.as_slice()), ("Enheten", c.ous.as_slice())] {
        for g in list {
            let name = g.name.trim();
            if !name_ok(name) || users.iter().any(|u| u.0 == name) {
                out.push(format!(
                    "{what} \"{name}\" har ett namn som inte går att använda, så den hoppas över."
                ));
                continue;
            }
            for m in &g.members {
                if !users.iter().any(|u| u.0 == m.trim()) {
                    out.push(format!(
                        "{what} \"{name}\" har medlemmen \"{}\", som inte är en användare.",
                        m.trim()
                    ));
                }
            }
        }
    }
    let groups: Vec<&str> = groups(s).iter().map(|g| g.0).collect();
    out.extend(share_problems(
        s,
        &users.iter().map(|u| u.0).collect::<Vec<_>>(),
        &groups,
    ));
    for f in &s.forwarders {
        if !f.trim().is_empty() && f.trim().parse::<std::net::IpAddr>().is_err() {
            out.push(format!(
                "\"{}\" är ingen giltig adress att vidarebefordra till.",
                f.trim()
            ));
        }
    }
    out
}

/// Utdelningar vars tillåtna namn inte finns i domänen.
fn share_problems(s: &Service, users: &[&str], groups: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for sh in &s.shares {
        let name = sh.name.trim();
        if !crate::fileserver::share_ok(name) {
            out.push(format!(
                "\"{name}\" är inget giltigt utdelningsnamn (gemener, siffror, - och _), så den \
                 hoppas över."
            ));
            continue;
        }
        for u in &sh.users {
            let u = u.trim();
            if !users.contains(&u) && !groups.contains(&u) {
                out.push(format!(
                    "Utdelningen \"{name}\" tillåter \"{u}\", som varken är en användare eller en \
                     grupp i domänen."
                ));
            }
        }
    }
    out
}

/// Problem för datorer och filservrar som är med i en domän, och för hela
/// ritningens domäner.
pub fn node_problems(t: &Topology, n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    let all = domains(t);
    let dcs = n.ns.services.iter().filter(|s| is_ad(s)).count();
    if dcs > 1 {
        out.push("En enhet kan bara vara domänkontrollant för en domän.".into());
    }
    if let Some(d) = all.iter().find(|d| d.node.id == n.id) {
        if d.address.is_none() {
            out.push("Domänkontrollanten har ingen IPv4-adress.".into());
        }
        if all.iter().any(|o| o.node.id != n.id && o.realm == d.realm) {
            out.push(format!(
                "Flera domänkontrollanter har domänen {}. Varje skapar en egen, så använd en.",
                d.realm
            ));
        }
    }
    let joined = n.ns.services.iter().filter(|s| is_member(s));
    let client = n.ns.ad_realm.trim();
    if !client.is_empty() {
        match find(t, client) {
            None => out.push(format!("Det finns ingen domänkontrollant för {client}.")),
            Some(d) => {
                let dc = d.address.map(|a| a.to_string()).unwrap_or_default();
                if !n.ns.nameservers.iter().any(|x| x.trim() == dc) {
                    out.push(format!(
                        "Datorn är med i {} men har inte domänkontrollanten ({dc}) som namnserver, \
                         så den hittar inte domänen.",
                        d.realm
                    ));
                }
            }
        }
    }
    for s in joined {
        match find(t, &s.ad_realm) {
            None => out.push(format!(
                "Det finns ingen domänkontrollant för {}, så filservern startar inte.",
                s.ad_realm.trim()
            )),
            Some(d) => {
                let users: Vec<&str> = users(d.service).iter().map(|u| u.0).collect();
                let groups: Vec<&str> = groups(d.service).iter().map(|g| g.0).collect();
                out.extend(share_problems(s, &users, &groups));
                if !s.accounts.is_empty() {
                    out.push("Filservern är med i domänen, så dess egna användare används inte.".into());
                }
            }
        }
    }
    out
}

/// Är `s` en Samba-filserver som ska vara med i en domän?
pub fn is_member(s: &Service) -> bool {
    crate::fileserver::is_files(s)
        && s.engine == crate::model::ServiceEngine::Samba
        && !s.ad_realm.trim().is_empty()
}

/// Standardtjänsten för en ny domänkontrollant.
pub fn new_service() -> Service {
    Service {
        kind: ServiceKind::DomainController,
        engine: crate::model::ServiceEngine::SambaAd,
        data_id: crate::svcdata::new_id(),
        accounts: vec![Account {
            name: "anna".into(),
            ..Account::default()
        }],
        groups: vec![LdapGroup {
            name: "personal".into(),
            members: vec!["anna".into()],
        }],
        ad: Some(Box::new(AdConfig {
            realm: DEFAULT_REALM.into(),
            ..AdConfig::default()
        })),
        ..Service::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Account, LdapGroup};

    fn lab() -> Topology {
        (crate::templates::all()
            .iter()
            .find(|t| t.id == "ad")
            .unwrap()
            .build)()
    }

    fn dc(t: &mut Topology) -> &mut Service {
        &mut t.nodes.iter_mut().find(|n| n.name == "dc1").unwrap().ns.services[0]
    }

    #[test]
    fn namn_och_losenord_kontrolleras() {
        assert!(realm_ok("labb.test") && realm_ok("ad.skolan.test"));
        for bad in ["labb", "labb..test", "-x.test", "labb.test\nfoo", "a b.test", ""] {
            assert!(!realm_ok(bad), "{bad}");
        }
        assert!(netbios_ok("LABB"));
        assert!(!netbios_ok("ETTVALDIGTLANGTNAMN") && !netbios_ok("LA BB"));
        assert!(name_ok("anna"));
        for bad in ["", "-a", "Anna", "a b", "a;b", "administrator", "krbtgt"] {
            assert!(!name_ok(bad), "{bad}");
        }
        assert_eq!(password_problem("anna", DEFAULT_PASSWORD), None);
        for bad in ["Ab1!", "bara sma bokstaver", "Anna-2024xx"] {
            assert!(password_problem("anna", bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn mallen_har_inga_fel_och_fel_upptacks() {
        let mut t = lab();
        let s = dc(&mut t);
        assert!(problems(s).is_empty(), "{:?}", problems(s));
        s.accounts.push(Account {
            name: "cia".into(),
            password: "kort".into(),
            ..Account::default()
        });
        s.groups.push(LdapGroup {
            name: "x\"y".into(),
            members: Vec::new(),
        });
        let found = problems(s).join("\n");
        assert!(found.contains("cia") && found.contains("x\"y"), "{found}");
        // Den nekade användaren skapas inte.
        assert!(users(s).iter().all(|u| u.0 != "cia"));
        assert!(groups(s).iter().all(|g| g.0 != "x\"y"));
    }

    #[test]
    fn losenorden_finns_bara_i_base64_i_kommandona() {
        let t = lab();
        let p = crate::plan::build_plan(&t, &crate::plan::PlanOptions::default());
        let text: String = p.cmds().map(|c| c.argv.join(" ")).collect();
        assert!(!text.contains(DEFAULT_PASSWORD));
    }

    #[test]
    fn nya_anvandare_andrar_inte_domanens_identitet() {
        let t = lab();
        let mut new = t.clone();
        dc(&mut new).accounts.push(Account {
            name: "cia".into(),
            ..Account::default()
        });
        assert_eq!(identities(&t), identities(&new));
        dc(&mut new).ad = Some(Box::new(AdConfig {
            realm: "annan.test".into(),
            ..AdConfig::default()
        }));
        assert_ne!(identities(&t), identities(&new));
    }

    #[test]
    fn delningarna_slapper_bara_in_gruppen() {
        let t = lab();
        let dom = find(&t, DEFAULT_REALM).unwrap();
        let fil = t.nodes.iter().find(|n| n.name == "fil1").unwrap();
        let conf = member_conf(&fil.ns.services[0], "fil1", &dom, "/run/natlabb/svc/fil1/s0");
        assert!(conf.contains("security = ads"), "{conf}");
        assert!(conf.contains("valid users = @\"LABB\\larare\""), "{conf}");
        assert_eq!(conf.matches("valid users").count(), 1, "{conf}");
    }

    #[test]
    fn loggen_ger_senaste_inloggningarna() {
        let log = "  Auth: [Kerberos KDC,ENC-TS Pre-authentication] user [(null)]\\[anna@LABB.TEST] at \
                   [Fri, 01 Jan 2027 10:00:00.1 UTC] with [aes256] status [NT_STATUS_OK] workstation\n\
                   Auth: [Kerberos KDC,ENC-TS Pre-authentication] user [(null)]\\[bo@LABB.TEST] at \
                   [Fri, 01 Jan 2027 10:00:01.1 UTC] with [aes256] status [NT_STATUS_WRONG_PASSWORD] x\n\
                   Auth: [Kerberos KDC,ENC-TS Pre-authentication] user [(null)]\\[FIL1$@LABB.TEST] at \
                   [Fri, 01 Jan 2027 10:00:02.1 UTC] with [aes256] status [NT_STATUS_OK] x\nskräp\n";
        let a = recent_logins(log, 10);
        let got: Vec<_> = a.iter().map(|a| (a.user.as_str(), a.ok)).collect();
        assert_eq!(got, [("anna", true), ("bo", false)]);
        assert_eq!(recent_logins(log, 1).len(), 1);
    }

    #[test]
    fn provets_svar_tolkas() {
        let l = parse_login(
            "anna",
            "pc1",
            true,
            "BILJETT 01/01/27 20:00:00\nGRUPP larare\n",
            "",
        );
        assert!(l.ok);
        assert_eq!(l.groups, ["larare"]);
        let l = parse_login("anna", "pc1", false, "FEL kinit: Password incorrect\n", "");
        assert!(!l.ok && l.error.contains("Password incorrect"), "{l:?}");
    }

    #[test]
    fn gamla_labbfiler_far_inga_nya_falt() {
        let json = serde_json::to_string(&Service::default()).unwrap();
        assert!(!json.contains("\"ad\"") && !json.contains("ad_realm"), "{json}");
    }
}
