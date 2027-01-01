//! Zero trust: en åtkomstgateway som släpper in efter vem och vilken enhet,
//! inte efter var i nätet man sitter.
//!
//! Gatewayen är en tjänst (`ServiceKind::AccessGateway`, Ubuntus nginx) på port
//! 443. Den har ett servercertifikat från labbets CA (se `crate::webcert`) och
//! kräver ett klientcertifikat (mTLS) från samma CA. Publicerade program
//! (`ZtApp`) nås med sitt DNS-namn; allt som inte tillåts uttryckligen nekas.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/     gatewayen
//!     service.conf   nginx.conf med policyn som `map`-block
//!     service.pid    nginx pid
//!     beslut.log     beslutsloggen (beslut.log.1 är förra varvet)
//!     zt/crl.pem     spärrlistorna, sammanslagna vid varje ändring
//!     tls/           gatewayens servercertifikat
//! /run/natlabb/zt/<dator>/<användare>.pem och .key   datorns klientcertifikat (0600)
//! /run/natlabb/zt/<dator>/<användare>/               förrådet (0700)
//! ```
//!
//! # Spärrning utan CA-nyckel
//!
//! Labbets CA sparar aldrig sin nyckel, så en spärrlista kan inte signeras i
//! efterhand. Därför får varje användare och dator en egen mellanutfärdare, och
//! när certifikaten skapas skrivs två spärrlistor per identitet: en tom och en
//! som spärrar certifikatet. Gatewayens `crl.pem` är de spärrlistor som
//! gäller just nu, så spärrning, upphävande och utgånget certifikat är bara ett
//! filbyte och en omläsning (`pkill -HUP`). Klienten byggs inte om.
//!
//! En ändring av grupper, villkor eller certifikatens tillstånd läser bara om
//! gatewayen. Ett nytt användare-och-dator-par eller ett nytt program utfärdar
//! om alla certifikat, som för HTTPS.
//!
//! # Beslutsloggen
//!
//! En rad JSON per anrop, i `beslut.log` (högst 512 KiB plus förra varvet).
//! Har noden en loggserver skickas raderna dit av loggsändaren
//! (`crate::syslog`) med etiketten `nginx-beslut:`. Fälten:
//!
//! ```text
//! tid        ISO 8601, gatewayens klocka
//! kalla      klientens IP-adress
//! anvandare  användarens namn, tomt utan godkänt certifikat
//! enhet      datorns namn, tomt utan godkänt certifikat
//! app        programmets namn, eller "?" för okänd adress
//! resultat   "tillåten" eller "nekad"
//! skal       t.ex. "gruppen Gäst får inte öppna Lön"
//! status     HTTP-status
//! metod      HTTP-metod
//! sokvag     sökvägen
//! cert       nginx klientkontroll, t.ex. SUCCESS, NONE eller FAILED:...
//! ```
//!
//! # Gränser
//!
//! Bara webbprogram (HTTP och HTTPS); inga rena TCP-program. Ingen
//! inloggning med lösenord mot katalogen som andra faktor. Datorns nycklar kan
//! läsas av allt som körs som root i labbet.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, Service, ServiceKind, Topology};

/// `$0` i skriptet som skriver gatewayens filer.
pub const SETUP_NAME: &str = "natlabb-zt";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-zt-start";
/// `$0` i skriptet som skyddar en backend.
pub const PROTECT_NAME: &str = "natlabb-zt-skydd";
/// Mappen för datorernas klientcertifikat.
pub const CLIENT_DIR: &str = "/run/natlabb/zt";
/// nftables-tabellen på en skyddad backend.
pub const TABLE: &str = "natlabb_zt";
/// Gatewayens beslutslogg.
pub const LOG_FILE: &str = "beslut.log";
/// Gatewayens port.
pub const PORT: u16 = 443;
/// Loggen roteras när den är större än så här.
pub const LOG_MAX: u32 = 524_288;
/// Så långt är varje del av konfigurationen (`allow` tar högst 4096 tecken).
const CHUNK: usize = 4000;
/// Flest användare och program.
pub const MAX_USERS: usize = 40;
pub const MAX_APPS: usize = 12;

/// Tillståndet för en användares certifikat.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum ZtCert {
    #[default]
    Valid,
    Expired,
    Revoked,
    None,
}

impl ZtCert {
    pub const ALL: [ZtCert; 4] = [ZtCert::Valid, ZtCert::Expired, ZtCert::Revoked, ZtCert::None];

    pub fn is_valid(&self) -> bool {
        *self == ZtCert::Valid
    }

    pub fn label(self) -> &'static str {
        match self {
            ZtCert::Valid => "giltigt",
            ZtCert::Expired => "utgånget",
            ZtCert::Revoked => "spärrat",
            ZtCert::None => "inget",
        }
    }

    /// Ordet som skriptet får.
    pub fn word(self) -> &'static str {
        match self {
            ZtCert::Valid => "valid",
            ZtCert::Expired => "expired",
            ZtCert::Revoked => "revoked",
            ZtCert::None => "none",
        }
    }
}

/// En användare och datorerna den använder.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZtUser {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "ZtCert::is_valid")]
    pub cert: ZtCert,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<NodeId>,
}

/// Ett publicerat program.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZtApp {
    pub name: String,
    /// DNS-namnet programmet nås med. Ska peka på gatewayen.
    pub dns: String,
    /// Noden med webbservern.
    pub backend: NodeId,
    /// Porten på backenden. 0 = 80 (443 med `https`).
    #[serde(default)]
    pub port: u16,
    /// Gatewayen ansluter till backenden med HTTPS och kontrollerar certifikatet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub https: bool,
    /// Grupper som får öppna programmet. Tomt = ingen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Bara från de här näten (CIDR). Tomt = alla.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Bara mellan de här timmarna (0-24). Båda 0 = alltid.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub from_hour: u8,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub to_hour: u8,
    /// Bara från hanterade datorer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_only: bool,
    /// Backenden tar bara emot porten från gatewayen (nftables).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protect: bool,
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

impl ZtApp {
    pub fn port(&self) -> u16 {
        match self.port {
            0 if self.https => 443,
            0 => 80,
            p => p,
        }
    }
}

/// Gatewayens policy.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZtConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<ZtUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<ZtApp>,
    /// Datorer som räknas som hanterade.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed: Vec<NodeId>,
    /// Kortlivade klientcertifikat (8 timmar i stället för ett år).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub short_lived: bool,
}

/// En användare med datorerna angivna med namn (för MCP).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SpecUser {
    pub name: String,
    pub groups: Vec<String>,
    pub cert: ZtCert,
    pub devices: Vec<String>,
}

/// Ett program med backenden angiven med namn (för MCP).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SpecApp {
    pub name: String,
    pub dns: String,
    pub backend: String,
    pub port: u16,
    pub https: bool,
    pub groups: Vec<String>,
    pub sources: Vec<String>,
    pub from_hour: u8,
    pub to_hour: u8,
    pub managed_only: bool,
    /// Utelämnad = skyddad.
    pub protect: Option<bool>,
}

/// Gatewayens policy med namn i stället för nodnummer (för MCP).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ZtSpec {
    pub users: Vec<SpecUser>,
    pub apps: Vec<SpecApp>,
    pub managed: Vec<String>,
    pub short_lived: bool,
}

/// Gör om namnen till nodnummer och kontrollerar värdena.
pub fn from_spec(t: &Topology, spec: &ZtSpec) -> Result<ZtConfig, String> {
    let find = |name: &str| {
        t.nodes
            .iter()
            .find(|n| n.name == name && n.creates_netns())
            .map(|n| n.id)
            .ok_or_else(|| format!("Det finns ingen dator eller server som heter {name}."))
    };
    if spec.users.len() > MAX_USERS || spec.apps.len() > MAX_APPS {
        return Err(format!(
            "Gatewayen tar högst {MAX_USERS} användare och {MAX_APPS} program."
        ));
    }
    let groups = |g: &[String]| -> Result<Vec<String>, String> {
        g.iter()
            .map(|g| {
                if name_ok(g) {
                    Ok(g.clone())
                } else {
                    Err(format!("Gruppnamnet \"{g}\" går inte att använda."))
                }
            })
            .collect()
    };
    let mut c = ZtConfig {
        short_lived: spec.short_lived,
        ..ZtConfig::default()
    };
    for u in &spec.users {
        if !user_ok(&u.name) {
            return Err(format!("Användarnamnet \"{}\" går inte att använda.", u.name));
        }
        c.users.push(ZtUser {
            name: u.name.clone(),
            groups: groups(&u.groups)?,
            cert: u.cert,
            devices: u.devices.iter().map(|d| find(d)).collect::<Result<_, _>>()?,
        });
    }
    for a in &spec.apps {
        let app = ZtApp {
            name: a.name.clone(),
            dns: a.dns.trim().to_ascii_lowercase(),
            backend: find(&a.backend)?,
            port: a.port,
            https: a.https,
            groups: groups(&a.groups)?,
            sources: a.sources.clone(),
            from_hour: a.from_hour,
            to_hour: a.to_hour,
            managed_only: a.managed_only,
            protect: a.protect.unwrap_or(true),
        };
        if !name_ok(&app.name) || dns_of(&app).is_none() {
            return Err(format!(
                "Programmet \"{}\" behöver ett enkelt namn och ett DNS-namn.",
                a.name
            ));
        }
        if app.from_hour > 24 || app.to_hour > 24 {
            return Err("Timmarna ska vara 0-24.".into());
        }
        if let Some(bad) = app
            .sources
            .iter()
            .find(|n| crate::postgres::network_ok(n).is_none())
        {
            return Err(format!("\"{bad}\" är inte ett giltigt nät."));
        }
        c.apps.push(app);
    }
    c.managed = spec.managed.iter().map(|d| find(d)).collect::<Result<_, _>>()?;
    Ok(c)
}

/// Är `s` en åtkomstgateway?
pub fn is_gateway(s: &Service) -> bool {
    s.kind == ServiceKind::AccessGateway
}

/// Policyn (tom när den saknas).
pub fn config_of(s: &Service) -> ZtConfig {
    s.zt.as_deref().cloned().unwrap_or_default()
}

/// Gatewayerna i ritningen: nod och tjänstens nummer.
pub fn gateways(t: &Topology) -> Vec<(&Node, usize)> {
    t.nodes
        .iter()
        .filter(|n| n.creates_netns())
        .flat_map(|n| {
            n.ns.services
                .iter()
                .enumerate()
                .filter(|(_, s)| is_gateway(s))
                .map(move |(i, _)| (n, i))
        })
        .collect()
}

/// Ett användarnamn: 1-20 av `a-z`, `0-9`, `.`, `_`, `-`.
pub fn user_ok(u: &str) -> bool {
    (1..=20).contains(&u.len())
        && !u.starts_with(['.', '-'])
        && u.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Ett namn på en grupp eller ett program: bokstäver, siffror, mellanslag,
/// `-`, `_` och `.` (1-32). Det går in i nginx-konfigurationen.
pub fn name_ok(n: &str) -> bool {
    (1..=32).contains(&n.chars().count())
        && n.trim() == n
        && n.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
}

/// DNS-namnet med gemener och utan avslutande punkt, om det är välformat.
pub fn dns_of(a: &ZtApp) -> Option<String> {
    let d = a.dns.trim().trim_end_matches('.').to_ascii_lowercase();
    crate::dns::domain_ok(&d).then_some(d)
}

/// Programmen som går att skriva i konfigurationen, utan dubbla namn.
pub fn apps(c: &ZtConfig) -> Vec<&ZtApp> {
    let mut out: Vec<&ZtApp> = Vec::new();
    for a in &c.apps {
        if name_ok(&a.name)
            && dns_of(a).is_some()
            && !out.iter().any(|o| dns_of(o) == dns_of(a))
            && out.len() < MAX_APPS
        {
            out.push(a);
        }
    }
    out
}

/// Identiteterna: användare och dator, med datorer som har en egen namnrymd.
pub fn identities<'a>(t: &'a Topology, c: &'a ZtConfig) -> Vec<(&'a ZtUser, &'a Node)> {
    let mut out: Vec<(&ZtUser, &Node)> = Vec::new();
    for u in c.users.iter().filter(|u| user_ok(&u.name)).take(MAX_USERS) {
        for id in &u.devices {
            let Some(n) = t.node(*id).filter(|n| n.creates_netns() && n.netns().is_some()) else {
                continue;
            };
            if !out.iter().any(|(o, d)| o.name == u.name && d.id == n.id) {
                out.push((u, n));
            }
        }
    }
    out
}

/// Certifikatets `CN`, t.ex. `anna@n7`.
pub fn ident(user: &str, device: NodeId) -> String {
    format!("{user}@n{device}")
}

/// Är `s` ett `CN` som skriptet får?
pub fn ident_ok(s: &str) -> bool {
    s.split_once('@').is_some_and(|(u, d)| {
        user_ok(u)
            && d.strip_prefix('n')
                .is_some_and(|n| !n.is_empty() && n.len() <= 20 && n.chars().all(|c| c.is_ascii_digit()))
    })
}

/// Förrådet med en användares certifikat på datorn `pc`.
pub fn client_store(pc: &str, user: &str) -> String {
    format!("{CLIENT_DIR}/{pc}/{user}")
}

/// Certifikatet och nyckeln datorn använder.
pub fn client_files(pc: &str, user: &str) -> (String, String) {
    (
        format!("{CLIENT_DIR}/{pc}/{user}.pem"),
        format!("{CLIENT_DIR}/{pc}/{user}.key"),
    )
}

/// Är `d` katalogen `CLIENT_DIR/<dator>` eller förrådet `.../<användare>`?
pub fn store_ok(d: &str) -> bool {
    let Some(rest) = d.strip_prefix(CLIENT_DIR).and_then(|r| r.strip_prefix('/')) else {
        return false;
    };
    let mut parts = rest.split('/');
    let pc = parts.next().unwrap_or("");
    let user = parts.next().unwrap_or("");
    pc_ok(pc) && user_ok(user) && parts.next().is_none()
}

fn pc_ok(n: &str) -> bool {
    !n.is_empty()
        && n != "."
        && n != ".."
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | ':' | '-'))
}

/// Ett certifikat att utfärda: förrådet, ordet till skriptet och `CN`.
pub type Client = (String, &'static str, String);

/// Certifikaten gatewayn `s` behöver.
pub fn clients(t: &Topology, s: &Service) -> Vec<Client> {
    let c = config_of(s);
    identities(t, &c)
        .into_iter()
        .map(|(u, n)| {
            (
                client_store(n.netns().unwrap_or(&n.name), &u.name),
                if c.short_lived { "klient-kort" } else { "klient" },
                ident(&u.name, n.id),
            )
        })
        .collect()
}

/// Skriptets del för en klient (i slingan i `crate::webcert::pki_script`):
/// `$d` = förrådet, `$state`, `$san` = `CN`.
macro_rules! issue_client {
    () => {
        r#"    if [ "$state" = klient ] || [ "$state" = klient-kort ]; then
        rm -rf "$d"
        mkdir -p "$d"
        chmod 700 "$d"
        export NL_CA="$t/i"
        rm -rf "$NL_CA"
        mkdir -p "$NL_CA/new"
        : >"$NL_CA/index"
        echo 01 >"$NL_CA/serial"
        echo 01 >"$NL_CA/crlnumber"
        genkey "$NL_CA/ca.key"
        openssl req -new -key "$NL_CA/ca.key" -subj "/O=Natlabb/CN=Natlabb klient $san" -out "$t/i.csr"
        export NL_CA="$t/ca"
        openssl ca -batch -notext -cert "$t/ca/ca.pem" -keyfile "$t/ca/ca.key" -in "$t/i.csr" -extensions ca_ext \
            -startdate "$(stamp '-3 years')" -enddate "$(stamp '+10 years')" -out "$t/i/ca.pem"
        export NL_CA="$t/i"
        printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nauthorityKeyIdentifier=keyid\n' >"$t/ext"
        for kind in ok exp; do
            genkey "$d/$kind.key"
            openssl req -new -key "$d/$kind.key" -subj "/O=Natlabb/CN=$san" -out "$t/c.csr"
            start="-1 day"
            end="+1 year"
            if [ "$state" = klient-kort ]; then
                start="-1 hour"
                end="+8 hours"
            fi
            if [ "$kind" = exp ]; then
                start="-2 years"
                end="-1 day"
            fi
            openssl ca -batch -notext -cert "$t/i/ca.pem" -keyfile "$t/i/ca.key" -in "$t/c.csr" -extfile "$t/ext" \
                -startdate "$(stamp "$start")" -enddate "$(stamp "$end")" -out "$d/$kind.pem"
        done
        openssl ca -gencrl -cert "$t/i/ca.pem" -keyfile "$t/i/ca.key" -out "$d/tom.crl"
        openssl ca -cert "$t/i/ca.pem" -keyfile "$t/i/ca.key" -revoke "$d/ok.pem"
        openssl ca -gencrl -cert "$t/i/ca.pem" -keyfile "$t/i/ca.key" -out "$d/rev.crl"
        cat "$t/i/ca.pem" >>"$d/ok.pem"
        cat "$t/i/ca.pem" >>"$d/exp.pem"
        export NL_CA="$t/ca"
        zt=1
        continue
    fi
"#
    };
}

/// Efter slingan: CA:ns egen spärrlista, som gatewayen behöver för
/// mellanutfärdarna.
macro_rules! root_crl {
    () => {
        r#"if [ -n "${zt:-}" ]; then
    export NL_CA="$t/ca"
    (umask 022; mkdir -p /run/natlabb/ca)
    openssl ca -gencrl -cert "$t/ca/ca.pem" -keyfile "$t/ca/ca.key" -out /run/natlabb/ca/root.crl
    chmod 644 /run/natlabb/ca/root.crl
fi
"#
    };
}

pub(crate) use {issue_client, root_crl};

/// Varför en användare på en dator får, eller inte får, öppna ett program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: String,
}

fn deny(reason: impl Into<String>) -> Decision {
    Decision {
        allowed: false,
        reason: reason.into(),
    }
}

/// Grupp- och datorvillkoren (det nginx får som fast värde per certifikat).
fn policy(c: &ZtConfig, u: &ZtUser, device: NodeId, a: &ZtApp) -> Decision {
    if a.managed_only && !c.managed.contains(&device) {
        return deny("enheten är inte hanterad");
    }
    if let Some(g) = a.groups.iter().find(|g| name_ok(g) && u.groups.contains(g)) {
        return Decision {
            allowed: true,
            reason: format!("tillåten: medlem i {g}"),
        };
    }
    let mine: Vec<&str> = u
        .groups
        .iter()
        .filter(|g| name_ok(g))
        .map(String::as_str)
        .collect();
    if mine.is_empty() {
        deny(format!("användaren har ingen grupp som får öppna {}", a.name))
    } else {
        deny(format!(
            "gruppen {} får inte öppna {}",
            mine.join(" och "),
            a.name
        ))
    }
}

/// Näten programmet tillåter, välformade.
fn sources(a: &ZtApp) -> Vec<String> {
    a.sources
        .iter()
        .filter_map(|n| crate::postgres::network_ok(n))
        .collect()
}

/// Ligger `ip` i nätet `net` (`adress/prefix`)?
fn in_net(ip: IpAddr, net: &str) -> bool {
    let Some((a, p)) = net.split_once('/') else {
        return false;
    };
    let (Ok(a), Ok(p)) = (a.parse::<IpAddr>(), p.parse::<u32>()) else {
        return false;
    };
    match (ip, a) {
        (IpAddr::V4(x), IpAddr::V4(y)) => {
            let m = u32::MAX.checked_shl(32 - p.min(32)).unwrap_or(0);
            u32::from(x) & m == u32::from(y) & m
        }
        (IpAddr::V6(x), IpAddr::V6(y)) => {
            let m = u128::MAX.checked_shl(128 - p.min(128)).unwrap_or(0);
            u128::from(x) & m == u128::from(y) & m
        }
        _ => false,
    }
}

/// Timmarna (0-23) programmet är öppet, eller `None` när det alltid är det.
fn hours(a: &ZtApp) -> Option<Vec<u8>> {
    let (f, t) = (a.from_hour.min(24), a.to_hour.min(24));
    if f == t {
        return None;
    }
    Some(
        (0..24)
            .filter(|h| {
                if f < t {
                    (f..t).contains(h)
                } else {
                    *h >= f || *h < t
                }
            })
            .collect(),
    )
}

/// Beslutet enligt ritningen. `hour` är klockslagets timme (lokal tid); utan
/// den prövas inte tidsvillkoret. Samma ordning som gatewayen.
pub fn decide(
    t: &Topology,
    c: &ZtConfig,
    u: &ZtUser,
    device: NodeId,
    a: &ZtApp,
    hour: Option<u8>,
) -> Decision {
    match u.cert {
        ZtCert::None => return deny("inget certifikat"),
        ZtCert::Expired => return deny("certifikatet har gått ut"),
        ZtCert::Revoked => return deny("certifikatet är spärrat"),
        ZtCert::Valid => {}
    }
    let nets = sources(a);
    if !a.sources.is_empty() {
        let ip = t
            .node(device)
            .and_then(|n| crate::services::node_addr(t, n))
            .and_then(|s| s.parse::<IpAddr>().ok());
        if !ip.is_some_and(|ip| nets.iter().any(|n| in_net(ip, n))) {
            return deny("utanför tillåtet nät");
        }
    }
    if let (Some(hs), Some(h)) = (hours(a), hour)
        && !hs.contains(&h)
    {
        return deny("utanför tillåtna tider");
    }
    policy(c, u, device, a)
}

/// En cell i matrisen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Cell {
    pub app: String,
    pub allowed: bool,
    pub reason: String,
}

/// En rad i matrisen: en användare på en dator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Row {
    pub user: String,
    pub device: String,
    pub groups: Vec<String>,
    pub cells: Vec<Cell>,
}

/// Matrisen användare mot program för gatewayen `s`, enligt ritningen.
pub fn matrix(t: &Topology, s: &Service, hour: Option<u8>) -> Vec<Row> {
    let c = config_of(s);
    identities(t, &c)
        .into_iter()
        .map(|(u, n)| Row {
            user: u.name.clone(),
            device: n.name.clone(),
            groups: u.groups.clone(),
            cells: apps(&c)
                .into_iter()
                .map(|a| {
                    let d = decide(t, &c, u, n.id, a, hour);
                    Cell {
                        app: a.name.clone(),
                        allowed: d.allowed,
                        reason: d.reason,
                    }
                })
                .collect(),
        })
        .collect()
}

/// Backendens adress (utan prefix).
pub fn backend_addr(t: &Topology, a: &ZtApp) -> Option<IpAddr> {
    let n = t.node(a.backend)?;
    crate::services::node_addr(t, n)?.parse().ok()
}

fn hostport(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

/// nginx-konfigurationen för gatewayen i tjänst `index` på `n`.
pub fn nginx_conf(t: &Topology, n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let c = config_of(s);
    let p = crate::services::paths_of(&n.name, s, index);
    let d = &p.dir;
    let ids = identities(t, &c);
    let dn = |u: &str, id: NodeId| format!("\"CN={},O=Natlabb\"", ident(u, id));
    let mut o = format!(
        "# Nätlabb: åtkomstgateway på {node}.\n\
         user nobody nogroup;\n\
         worker_processes 1;\n\
         pid {pid};\n\
         error_log {error} warn;\n\
         events {{\n    worker_connections 128;\n}}\n\
         http {{\n\
         \x20   charset utf-8;\n\
         \x20   default_type text/plain;\n\
         \x20   server_tokens off;\n\
         \x20   map_hash_bucket_size 128;\n\
         \x20   server_names_hash_bucket_size 128;\n\
         \x20   client_body_temp_path {d}/tmp/body;\n\
         \x20   proxy_temp_path {d}/tmp/proxy;\n\
         \x20   fastcgi_temp_path {d}/tmp/fastcgi;\n\
         \x20   uwsgi_temp_path {d}/tmp/uwsgi;\n\
         \x20   scgi_temp_path {d}/tmp/scgi;\n\
         \x20   proxy_buffering off;\n\
         \x20   proxy_max_temp_file_size 0;\n",
        node = n.name,
        pid = p.pid,
        error = p.error,
    );
    o.push_str("    map $ssl_client_s_dn $nl_user {\n        default \"\";\n");
    for (u, pc) in &ids {
        o.push_str(&format!("        {} \"{}\";\n", dn(&u.name, pc.id), u.name));
    }
    o.push_str("    }\n    map $ssl_client_s_dn $nl_dev {\n        default \"\";\n");
    for (u, pc) in &ids {
        let name = pc.netns().unwrap_or("");
        o.push_str(&format!("        {} \"{name}\";\n", dn(&u.name, pc.id)));
    }
    o.push_str(
        "    }\n\
         \x20   map $ssl_client_verify $nl_certreason {\n\
         \x20       NONE \"inget certifikat\";\n\
         \x20       \"~expired\" \"certifikatet har gått ut\";\n\
         \x20       \"~revoked\" \"certifikatet är spärrat\";\n\
         \x20       default \"certifikatet godtas inte\";\n\
         \x20   }\n\
         \x20   map $nl_reason $nl_res {\n\
         \x20       \"~^tillåten\" \"tillåten\";\n\
         \x20       default \"nekad\";\n\
         \x20   }\n",
    );
    let apps = apps(&c);
    for (i, a) in apps.iter().enumerate() {
        o.push_str(&format!(
            "    map $ssl_client_s_dn $nl_pol{i} {{\n        default \"okänd identitet\";\n"
        ));
        for (u, pc) in &ids {
            o.push_str(&format!(
                "        {} \"{}\";\n",
                dn(&u.name, pc.id),
                policy(&c, u, pc.id, a).reason
            ));
        }
        o.push_str("    }\n");
        let nets = sources(a);
        if a.sources.is_empty() {
            o.push_str(&format!(
                "    map $host $nl_src{i} {{\n        default 1;\n    }}\n"
            ));
        } else {
            o.push_str(&format!("    geo $nl_src{i} {{\n        default 0;\n"));
            for net in nets {
                o.push_str(&format!("        {net} 1;\n"));
            }
            o.push_str("    }\n");
        }
        match hours(a) {
            None => o.push_str(&format!(
                "    map $host $nl_time{i} {{\n        default 1;\n    }}\n"
            )),
            Some(hs) => {
                let alt: Vec<String> = hs.iter().map(|h| format!("{h:02}")).collect();
                o.push_str(&format!(
                    "    map $time_iso8601 $nl_time{i} {{\n        default 0;\n        \"~T({}):\" 1;\n    }}\n",
                    alt.join("|")
                ));
            }
        }
        o.push_str(&format!(
            "    map \"$nl_src{i}:$nl_time{i}\" $nl_dec{i} {{\n\
             \x20       \"~^0:\" \"utanför tillåtet nät\";\n\
             \x20       \"~:0$\" \"utanför tillåtna tider\";\n\
             \x20       default $nl_pol{i};\n\
             \x20   }}\n"
        ));
    }
    o.push_str(&format!(
        "    log_format nl escape=json '{{\"tid\":\"$time_iso8601\",\"kalla\":\"$remote_addr\",\
         \"anvandare\":\"$nl_user\",\"enhet\":\"$nl_dev\",\"app\":\"$nl_app\",\"resultat\":\"$nl_res\",\
         \"skal\":\"$nl_reason\",\"status\":$status,\"metod\":\"$request_method\",\"sokvag\":\"$uri\",\
         \"cert\":\"$ssl_client_verify\"}}';\n\
         \x20   access_log {d}/{LOG_FILE} nl;\n\
         \x20   ssl_certificate {d}/tls/web.pem;\n\
         \x20   ssl_certificate_key {d}/tls/web.key;\n\
         \x20   ssl_client_certificate {ca};\n\
         \x20   ssl_verify_client on;\n\
         \x20   ssl_verify_depth 2;\n\
         \x20   ssl_crl {d}/zt/crl.pem;\n",
        ca = crate::webcert::CA_FILE,
    ));
    let v6 = t.ipv6_on(n.id);
    let listen = |extra: &str| {
        let mut l = format!("        listen {PORT} ssl{extra};\n");
        if v6 {
            l.push_str(&format!("        listen [::]:{PORT} ssl{extra};\n"));
        }
        l
    };
    // Certifikatfel (495) och saknat certifikat (496) får ett skäl på svenska.
    let cert_error = |app: &str| {
        format!(
            "        error_page 495 496 = @nl_cert;\n\
             \x20       location @nl_cert {{\n\
             \x20           set $nl_app \"{app}\";\n\
             \x20           set $nl_reason $nl_certreason;\n\
             \x20           return 403 \"nekad: $nl_reason\\n\";\n\
             \x20       }}\n"
        )
    };
    o.push_str(&format!(
        "    server {{\n{listen}\
         \x20       server_name _;\n{cert}\
         \x20       location / {{\n\
         \x20           set $nl_app \"?\";\n\
         \x20           set $nl_reason \"okänd adress\";\n\
         \x20           return 404 \"nekad: $nl_reason\\n\";\n\
         \x20       }}\n\
         \x20   }}\n",
        listen = listen(" default_server"),
        cert = cert_error("?"),
    ));
    for (i, a) in apps.iter().enumerate() {
        let dns = dns_of(a).unwrap_or_default();
        let pass = match backend_addr(t, a) {
            None => "return 502 \"backenden har ingen adress\\n\";".to_string(),
            Some(ip) => {
                let scheme = if a.https { "https" } else { "http" };
                let mut s = String::from(
                    "proxy_set_header Host $host;\n\
                     \x20           proxy_set_header X-Forwarded-User $nl_user;\n\
                     \x20           proxy_set_header X-Forwarded-For $remote_addr;\n\
                     \x20           proxy_set_header X-Forwarded-Groups \"\";\n\
                     \x20           proxy_set_header X-Remote-User \"\";\n",
                );
                if a.https {
                    let label = t
                        .node(a.backend)
                        .map(|b| crate::ipsec_cert::label(&b.name))
                        .unwrap_or_default();
                    s.push_str(&format!(
                        "            proxy_ssl_trusted_certificate {ca};\n\
                         \x20           proxy_ssl_verify on;\n\
                         \x20           proxy_ssl_server_name on;\n\
                         \x20           proxy_ssl_name {label}.natlabb;\n",
                        ca = crate::webcert::CA_FILE,
                    ));
                }
                s.push_str(&format!(
                    "            proxy_pass {scheme}://{};",
                    hostport(ip, a.port())
                ));
                s
            }
        };
        o.push_str(&format!(
            "    server {{\n{listen}\
             \x20       server_name {dns};\n{cert}\
             \x20       location / {{\n\
             \x20           set $nl_app \"{app}\";\n\
             \x20           set $nl_reason $nl_dec{i};\n\
             \x20           if ($nl_res != \"tillåten\") {{\n\
             \x20               return 403 \"nekad: $nl_reason\\n\";\n\
             \x20           }}\n\
             \x20           {pass}\n\
             \x20       }}\n\
             \x20   }}\n",
            listen = listen(""),
            cert = cert_error(&a.name),
            app = a.name,
        ));
    }
    o.push_str("}\n");
    o
}

/// Skriptet som skriver konfigurationen, spärrlistorna och datorernas
/// certifikat. Argument: katalogen, konfigurationen (base64) och tre per
/// identitet: förrådet, användaren och tillståndet. Konfigurationen delas i
/// flera argument (se `CHUNK`), med antalet först.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver åtkomstgatewayens filer.
set -e
d="$1"
umask 022
# Root skriver bara i kataloger som root äger: en tagen arbetsprocess
# (nobody) ska inte kunna lägga en länk där. Därför ägs `tmp` av root och
# nginx får bara de färdiga underkatalogerna.
mkdir -p "$d/tmp" "$d/zt"
chown root "$d" "$d/tmp" "$d/zt"
chmod 755 "$d/tmp" "$d/zt"
for x in body proxy fastcgi uwsgi scgi; do
    mkdir -p "$d/tmp/$x"
    chown -h nobody "$d/tmp/$x"
done
parts="$2"
shift 2
: > "$d/zt/conf.b64"
while [ "$parts" -gt 0 ]; do
    printf '%s' "$1" >> "$d/zt/conf.b64"
    shift
    parts=$((parts - 1))
done
base64 -d < "$d/zt/conf.b64" > "$d/service.conf"
rm -f "$d/zt/conf.b64"
: > "$d/zt/crl.new"
if [ -f /run/natlabb/ca/root.crl ]; then
    cat /run/natlabb/ca/root.crl >> "$d/zt/crl.new"
fi
umask 077
while [ "$#" -ge 3 ]; do
    s="$1"
    u="$2"
    state="$3"
    shift 3
    pc="${s%/*}"
    crl=tom
    kind=ok
    case "$state" in
        expired) kind=exp ;;
        revoked) crl=rev ;;
        none) kind= ;;
    esac
    cat "$s/$crl.crl" >> "$d/zt/crl.new"
    if [ -z "$kind" ]; then
        rm -f "$pc/$u.pem" "$pc/$u.key"
    else
        cmp -s "$s/$kind.pem" "$pc/$u.pem" || cp "$s/$kind.pem" "$pc/$u.pem"
        cmp -s "$s/$kind.key" "$pc/$u.key" || cp "$s/$kind.key" "$pc/$u.key"
        chmod 600 "$pc/$u.pem" "$pc/$u.key"
    fi
done
mv "$d/zt/crl.new" "$d/zt/crl.pem"
"#
}

/// argv (utan `ip netns exec`) som skriver gatewayens filer.
pub fn setup_argv(t: &Topology, n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let mut v: Vec<String> = ["sh", "-c", setup_script(), SETUP_NAME]
        .map(String::from)
        .to_vec();
    v.push(p.dir);
    let b64 = crate::services::base64(&nginx_conf(t, n, index));
    let parts: Vec<String> = b64
        .as_bytes()
        .chunks(CHUNK)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    v.push(parts.len().to_string());
    v.extend(parts);
    let c = config_of(s);
    for (u, pc) in identities(t, &c) {
        v.push(client_store(pc.netns().unwrap_or(&pc.name), &u.name));
        v.push(u.name.clone());
        v.push(u.cert.word().to_string());
    }
    v
}

/// Startskriptet: startar nginx och roterar beslutsloggen så länge det kör.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar åtkomstgatewayen och håller beslutsloggen liten.
set -e
d="$1"
nginx -c "$d/service.conf" -p "$d/" -e "$d/error.log"
(
    while [ -f "$d/service.pid" ] && pkill -0 -F "$d/service.pid" 2>/dev/null; do
        size=$(stat -c %s "$d/beslut.log" 2>/dev/null || echo 0)
        if [ "$size" -gt 524288 ]; then
            mv -f "$d/beslut.log" "$d/beslut.log.1"
            pkill -USR1 -F "$d/service.pid" || true
        fi
        sleep 1
    done
) </dev/null >/dev/null 2>&1 &
"#
}

/// argv (utan `ip netns exec`) som startar gatewayen.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    ["sh", "-c", start_script(), START_NAME, &p.dir]
        .map(String::from)
        .to_vec()
}

/// argv som läser om gatewayens konfiguration och spärrlistor.
pub fn reload_argv(n: &Node, index: usize) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    ["pkill", "-HUP", "-F", &p.pid].map(String::from).to_vec()
}

/// Får skriptet argumenten? (Används av `allow`.)
pub fn setup_args_ok(args: &[String]) -> bool {
    let [dir, count, rest @ ..] = args else {
        return false;
    };
    let Some(count) = count
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=rest.len()).contains(n))
    else {
        return false;
    };
    let (conf, ids) = rest.split_at(count);
    crate::services::dir_ok(dir)
        && conf.iter().all(|c| {
            !c.is_empty()
                && c.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        })
        && ids.len().is_multiple_of(3)
        && ids.chunks(3).all(|c| {
            store_ok(&c[0])
                && c[0].ends_with(&format!("/{}", c[1]))
                && matches!(c[2].as_str(), "valid" | "expired" | "revoked" | "none")
        })
}

/// Vem som får nå en skyddad backend: port och gatewayernas adresser.
pub fn protection(t: &Topology, backend: NodeId) -> Vec<(u16, Vec<IpAddr>)> {
    let mut out: Vec<(u16, Vec<IpAddr>)> = Vec::new();
    for (gw, i) in gateways(t) {
        let c = config_of(&gw.ns.services[i]);
        for a in apps(&c)
            .into_iter()
            .filter(|a| a.protect && a.backend == backend && gw.id != backend)
        {
            let addrs = node_addrs(t, gw);
            let port = a.port();
            match out.iter_mut().find(|(p, _)| *p == port) {
                Some((_, list)) => {
                    for x in addrs {
                        if !list.contains(&x) {
                            list.push(x);
                        }
                    }
                }
                None => out.push((port, addrs)),
            }
        }
    }
    // Webbrandväggens skyddade servrar använder samma tabell.
    for (port, addrs) in crate::waf::protection(t, backend) {
        match out.iter_mut().find(|(p, _)| *p == port) {
            Some((_, list)) => {
                for x in addrs {
                    if !list.contains(&x) {
                        list.push(x);
                    }
                }
            }
            None => out.push((port, addrs)),
        }
    }
    out.sort_by_key(|x| x.0);
    out
}

/// Alla nodens adresser utom länklokala.
pub(crate) fn node_addrs(t: &Topology, n: &Node) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for l in t.links_of(n.id) {
        let Some((me, _)) = l.ends_for(n.id) else {
            continue;
        };
        for a in me
            .iface
            .addrs
            .iter()
            .chain(me.iface.vlans.iter().flat_map(|s| s.addrs.iter()))
        {
            if let Ok(ip) = a.split('/').next().unwrap_or("").trim().parse::<IpAddr>()
                && !matches!(ip, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

/// Skriptet som skyddar en backend. Argument: port och adresser (kommatecken)
/// för varje skyddad port. Utan argument tas skyddet bort.
pub fn protect_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: bara åtkomstgatewayen får nå de skyddade portarna.
set -e
rules=""
while [ "$#" -ge 2 ]; do
    port="$1"
    v4=""
    v6=""
    for a in $(printf '%s' "$2" | tr ',' ' '); do
        case "$a" in
            *:*) v6="$v6${v6:+, }$a" ;;
            *) v4="$v4${v4:+, }$a" ;;
        esac
    done
    shift 2
    if [ -n "$v4" ]; then
        rules="$rules
        meta nfproto ipv4 tcp dport $port ip saddr != { $v4 } drop"
    else
        rules="$rules
        meta nfproto ipv4 tcp dport $port drop"
    fi
    if [ -n "$v6" ]; then
        rules="$rules
        meta nfproto ipv6 tcp dport $port ip6 saddr != { $v6 } drop"
    else
        rules="$rules
        meta nfproto ipv6 tcp dport $port drop"
    fi
done
nft "add table inet natlabb_zt; delete table inet natlabb_zt"
[ -n "$rules" ] || exit 0
nft -f - <<EOF
table inet natlabb_zt {
    chain input {
        type filter hook input priority -5; policy accept;
        iifname "lo" accept$rules
    }
}
EOF
"#
}

/// argv (utan `ip netns exec`) som sätter skyddet på `backend`.
pub fn protect_argv(t: &Topology, backend: NodeId) -> Vec<String> {
    let mut v: Vec<String> = ["sh", "-c", protect_script(), PROTECT_NAME]
        .map(String::from)
        .to_vec();
    for (port, addrs) in protection(t, backend) {
        v.push(port.to_string());
        let list: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
        v.push(list.join(","));
    }
    v
}

/// Får skyddsskriptet argumenten?
pub fn protect_args_ok(args: &[String]) -> bool {
    args.len().is_multiple_of(2)
        && args.chunks(2).all(|c| {
            c[0].parse::<u16>().is_ok_and(|p| p > 0)
                && (c[1].is_empty() || c[1].split(',').all(|a| a.parse::<IpAddr>().is_ok()))
        })
}

/// argv för att prova åtkomst från datorn `pc` (i dess namnrymd).
/// `cert` = false när användaren inte har något certifikat.
pub fn probe_argv(pc: &str, user: &str, dns: &str, cert: bool) -> Vec<String> {
    let mut v: Vec<String> = [
        "ip",
        "netns",
        "exec",
        pc,
        "curl",
        "-sS",
        "--noproxy",
        "*",
        "--max-time",
        "10",
    ]
    .map(String::from)
    .to_vec();
    if cert {
        let (pem, key) = client_files(pc, user);
        v.extend(["--cert".to_string(), pem, "--key".to_string(), key]);
    }
    v.extend([
        "--write-out".to_string(),
        "NATLABB-STATUS=%{http_code}".to_string(),
        format!("https://{dns}/"),
    ]);
    v
}

/// Vad ett prov gav.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Probe {
    pub user: String,
    pub device: String,
    pub app: String,
    /// Kom anropet fram till programmet?
    pub allowed: bool,
    /// Gatewayens skäl, eller felet från curl.
    pub reason: String,
    /// HTTP-status, 0 när inget svar kom.
    pub status: u16,
    /// Vad ritningen säger.
    pub expected: bool,
    pub expected_reason: String,
}

/// Tolkar utskriften från `probe_argv`.
pub fn parse_probe(ok: bool, stdout: &str, stderr: &str) -> (bool, String, u16) {
    let (body, status) = match stdout.rsplit_once("NATLABB-STATUS=") {
        Some((b, s)) => (b, s.trim().parse().unwrap_or(0)),
        None => (stdout, 0),
    };
    if !ok || status == 0 {
        let why = stderr.lines().next().unwrap_or("inget svar");
        return (false, crate::syslog::clean(why), 0);
    }
    if let Some(r) = body.strip_prefix("nekad: ") {
        return (false, crate::syslog::clean(r.trim()), status);
    }
    let reason = if status < 400 {
        "tillåten".to_string()
    } else {
        format!("programmet svarade {status}")
    };
    (status != 403, reason, status)
}

/// Prövar `user` på dator `device` (namn, valfritt) mot `app` i gatewayen.
pub fn probe(
    t: &Topology,
    user: &str,
    device: Option<&str>,
    app: &str,
    hour: Option<u8>,
    run: &crate::speedtest::Runner,
) -> Result<Probe, String> {
    let gws = gateways(t);
    if gws.is_empty() {
        return Err("Det finns ingen åtkomstgateway i ritningen.".into());
    }
    for (gw, i) in gws {
        let c = config_of(&gw.ns.services[i]);
        let Some(a) = apps(&c)
            .into_iter()
            .find(|a| a.name == app || dns_of(a).as_deref() == Some(app))
        else {
            continue;
        };
        let Some((u, pc)) = identities(t, &c)
            .into_iter()
            .find(|(u, pc)| u.name == user && device.is_none_or(|d| d == pc.name))
        else {
            return Err(format!(
                "Användaren {user} finns inte, eller har ingen sådan dator."
            ));
        };
        let dns = dns_of(a).unwrap_or_default();
        let ns = pc.netns().unwrap_or(&pc.name);
        let argv = probe_argv(ns, &u.name, &dns, u.cert != ZtCert::None);
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let o = run(&argv, Duration::from_secs(20), &cancel);
        let (allowed, reason, status) = parse_probe(o.code == Some(0), &o.stdout, &o.stderr);
        let want = decide(t, &c, u, pc.id, a, hour);
        return Ok(Probe {
            user: u.name.clone(),
            device: pc.name.clone(),
            app: a.name.clone(),
            allowed,
            reason,
            status,
            expected: want.allowed,
            expected_reason: want.reason,
        });
    }
    Err(format!("Det finns inget program som heter {app}."))
}

impl Probe {
    /// En rad med resultatet och vad ritningen säger.
    pub fn line(&self) -> String {
        let got = if self.allowed { "tillåten" } else { "nekad" };
        let want = if self.expected { "tillåten" } else { "nekad" };
        let (user, device, app, why) = (&self.user, &self.device, &self.app, &self.expected_reason);
        if self.reason == got || self.reason.is_empty() {
            return format!("{user} på {device} till {app}: {got}. Ritningen säger {want} ({why}).");
        }
        format!(
            "{user} på {device} till {app}: {got} ({}). Ritningen säger {want} ({why}).",
            self.reason
        )
    }
}

/// Klockslagets timme (0-23) i datorns tidszon, som nginx använder.
pub fn hour_now() -> u8 {
    // SAFETY: time och localtime_r skriver bara i det vi ger dem.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        u8::try_from(tm.tm_hour).unwrap_or(0)
    }
}

/// Matrisen, statistiken och de senaste besluten.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Overview {
    pub apps: Vec<String>,
    pub matrix: Vec<Row>,
    /// (program, tillåtna, nekade).
    pub stats: Vec<(String, u32, u32)>,
    /// De nyaste besluten, nyaste sist.
    pub decisions: Vec<Entry>,
    /// Varför loggen inte kunde läsas.
    pub log_error: Option<String>,
}

impl Overview {
    /// Rader för text- och kommandoradsutskrifter.
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.matrix {
            for c in &r.cells {
                let got = if c.allowed { "tillåten" } else { "nekad" };
                out.push(format!(
                    "{} på {} till {}: {got} ({})",
                    r.user, r.device, c.app, c.reason
                ));
            }
        }
        for (app, ok, no) in &self.stats {
            out.push(format!("{app}: {ok} tillåtna, {no} nekade"));
        }
        for e in self.decisions.iter().rev().take(20).rev() {
            out.push(format!(
                "{} {} {} {}: {}",
                e.tid,
                if e.anvandare.is_empty() {
                    &e.kalla
                } else {
                    &e.anvandare
                },
                e.app,
                e.resultat,
                e.skal
            ));
        }
        if let Some(e) = &self.log_error {
            out.push(e.clone());
        }
        out
    }
}

/// Matrisen ur ritningen, med loggen när den finns.
pub fn overview(
    t: &Topology,
    log: Option<Result<Vec<Entry>, String>>,
    hour: Option<u8>,
) -> Result<Overview, String> {
    let gws = gateways(t);
    if gws.is_empty() {
        return Err("Det finns ingen åtkomstgateway i ritningen.".into());
    }
    let mut o = Overview::default();
    for (n, i) in gws {
        let s = &n.ns.services[i];
        for a in apps(&config_of(s)) {
            if !o.apps.contains(&a.name) {
                o.apps.push(a.name.clone());
            }
        }
        o.matrix.extend(matrix(t, s, hour));
    }
    match log {
        Some(Ok(l)) => {
            o.stats = stats(&l);
            let skip = l.len().saturating_sub(200);
            o.decisions = l.into_iter().skip(skip).collect();
        }
        Some(Err(e)) => o.log_error = Some(e),
        None => o.log_error = Some("Nätet är inte byggt än.".into()),
    }
    Ok(o)
}

/// En rad ur beslutsloggen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub tid: String,
    pub kalla: String,
    pub anvandare: String,
    pub enhet: String,
    pub app: String,
    pub resultat: String,
    pub skal: String,
    pub status: u16,
    pub metod: String,
    pub sokvag: String,
    pub cert: String,
}

/// Läser raderna; trasiga hoppas över och texten rensas.
pub fn parse_log(text: &str) -> Vec<Entry> {
    let clean = |s: &str| crate::syslog::clean(s);
    text.lines()
        .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
        .map(|e| Entry {
            tid: clean(&e.tid),
            kalla: clean(&e.kalla),
            anvandare: clean(&e.anvandare),
            enhet: clean(&e.enhet),
            app: clean(&e.app),
            resultat: clean(&e.resultat),
            skal: clean(&e.skal),
            status: e.status,
            metod: clean(&e.metod),
            sokvag: clean(&e.sokvag),
            cert: clean(&e.cert),
        })
        .collect()
}

/// Antal tillåtna och nekade anrop per program.
pub fn stats(log: &[Entry]) -> Vec<(String, u32, u32)> {
    let mut out: Vec<(String, u32, u32)> = Vec::new();
    for e in log {
        let i = out.iter().position(|x| x.0 == e.app).unwrap_or_else(|| {
            out.push((e.app.clone(), 0, 0));
            out.len() - 1
        });
        if e.resultat == "tillåten" {
            out[i].1 += 1;
        } else {
            out[i].2 += 1;
        }
    }
    out.sort();
    out
}

/// argv som läser de senaste raderna ur en gateways logg.
pub fn log_argv(n: &Node, index: usize, lines: u32) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    vec![
        "tail".into(),
        "-n".into(),
        lines.min(2000).to_string(),
        format!("{}/{LOG_FILE}", p.dir),
    ]
}

/// Loggen från alla gatewayer i det byggda nätet (nyaste sist).
pub fn read_log(t: &Topology, lines: u32, run: &crate::speedtest::Runner) -> Result<Vec<Entry>, String> {
    let gws = gateways(t);
    if gws.is_empty() {
        return Err("Det finns ingen åtkomstgateway i ritningen.".into());
    }
    let mut out = Vec::new();
    for (n, i) in gws {
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let o = run(&log_argv(n, i, lines), Duration::from_secs(10), &cancel);
        if o.code != Some(0) {
            return Err(format!(
                "Beslutsloggen på {} går inte att läsa. Är nätet byggt?",
                n.name
            ));
        }
        out.extend(parse_log(&o.stdout));
    }
    out.sort_by(|a, b| a.tid.cmp(&b.tid));
    Ok(out)
}

/// Varningar om ritningen: (nod, meddelande).
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for (n, i) in gateways(t) {
        let s = &n.ns.services[i];
        let c = config_of(s);
        let mut warn = |m: String| out.push((n.id, m));
        if c.apps.is_empty() {
            warn("Åtkomstgatewayen har inga program, så ingen kommer åt något.".into());
        }
        let gw_addrs = node_addrs(t, n);
        for u in &c.users {
            if !user_ok(&u.name) {
                warn(format!(
                    "Användarnamnet \"{}\" går inte att använda (a-z, 0-9, punkt, _ och -, högst 20 tecken).",
                    u.name
                ));
            } else if !u
                .devices
                .iter()
                .any(|d| t.node(*d).is_some_and(|x| x.creates_netns()))
            {
                warn(format!(
                    "Användaren {} har ingen dator, så den kan inte logga in.",
                    u.name
                ));
            }
        }
        for a in &c.apps {
            if !name_ok(&a.name) || dns_of(a).is_none() {
                warn(format!(
                    "Programmet \"{}\" hoppas över: det behöver ett enkelt namn och ett DNS-namn.",
                    a.name
                ));
                continue;
            }
            let dns = dns_of(a).unwrap_or_default();
            if a.groups.is_empty() {
                warn(format!(
                    "Programmet {} har ingen grupp, så ingen kommer in.",
                    a.name
                ));
            }
            let points = dns_points_to(t, &dns);
            if !points.iter().any(|ip| gw_addrs.contains(ip)) {
                warn(format!(
                    "Namnet {dns} pekar inte på gatewayen i labbets DNS. Lägg in namnet där."
                ));
            }
            match t.node(a.backend).filter(|b| b.creates_netns()) {
                None => warn(format!("Programmet {} har ingen backend.", a.name)),
                Some(b) => {
                    if backend_addr(t, a).is_none() {
                        warn(format!("Backenden {} har ingen IP-adress.", b.name));
                    }
                    if !b.ns.services.iter().any(|x| {
                        x.kind == ServiceKind::Web
                            && (a.https && x.https || !a.https && crate::services::port(x) == a.port())
                    }) {
                        warn(format!(
                            "Backenden {} har ingen webbserver på port {}.",
                            b.name,
                            a.port()
                        ));
                    }
                    if !a.protect {
                        warn(format!(
                            "{} kan nås direkt på {} utan gatewayen. Slå på \"Skydda bakom gatewayen\".",
                            a.name, b.name
                        ));
                    } else if a.backend == n.id {
                        warn(format!(
                            "{} ligger på gatewayen själv och kan inte skyddas så.",
                            a.name
                        ));
                    }
                }
            }
        }
    }
    out
}

/// Adresserna labbets DNS-zoner ger för `name` (A, AAAA och ett led CNAME).
pub fn dns_points_to(t: &Topology, name: &str) -> Vec<IpAddr> {
    use crate::model::DnsRecordKind as K;
    let records: Vec<_> = t
        .nodes
        .iter()
        .flat_map(|n| n.ns.services.iter())
        .filter(|s| s.kind == ServiceKind::Dns)
        .flat_map(|s| s.zones.iter())
        .flat_map(|z| {
            let zone = z.name.trim_end_matches('.').to_ascii_lowercase();
            z.records.iter().filter_map(move |r| {
                let n = crate::dns::fqdn(&r.name, &zone)?;
                Some((
                    n.trim_end_matches('.').to_ascii_lowercase(),
                    r.kind,
                    r.value.clone(),
                    zone.clone(),
                ))
            })
        })
        .collect();
    let direct = |name: &str| -> Vec<IpAddr> {
        records
            .iter()
            .filter(|r| r.0 == name && matches!(r.1, K::A | K::Aaaa))
            .filter_map(|r| r.2.parse().ok())
            .collect()
    };
    let mut out = direct(name);
    for r in records.iter().filter(|r| r.0 == name && r.1 == K::Cname) {
        if let Some(to) = crate::dns::fqdn(&r.2, &r.3) {
            out.extend(direct(&to.trim_end_matches('.').to_ascii_lowercase()));
        }
    }
    out
}

#[cfg(test)]
#[path = "zerotrust_tests.rs"]
pub(crate) mod tests;
