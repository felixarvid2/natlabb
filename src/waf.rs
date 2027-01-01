//! Webbrandvägg (WAF): nginx med ModSecurity och OWASP:s regler (CRS) som
//! omvänd proxy framför en eller flera webbservrar i ritningen.
//!
//! Tjänsten är `ServiceKind::Waf`. Servrarna bakom den står i
//! `Service::backends`, HTTPS i `Service::https` (labbets CA, se
//! `crate::webcert`) och resten i `Service::waf`. Modulen laddas ur paketets
//! sökväg i en egen `nginx.conf`; `/etc/nginx` rörs aldrig. CRS-reglerna läses
//! direkt ur paketet. Labbfilen kan bara välja bland fasta val, så ingen text
//! därifrån blir en regel.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     service.conf   nginx.conf
//!     rules.conf     ModSecurity-inställningarna och de egna reglerna
//!     audit.log      ModSecurity (JSON), läses och töms av logg-programmet
//!     takt.log       en rad per begäran (takt och storlek), likaså
//!     waf.log        händelserna, en JSON-rad var (waf.log.1 är förra varvet)
//!     logg/          logg-programmets pid-fil
//! ```
//!
//! `natlabb waf-logg KATALOG/logg` översätter nginx och ModSecuritys loggar
//! till händelser. Det lämnar root (`nobody`) innan det läser en enda rad.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::{Backend, Node, NodeId, Service, ServiceKind, Topology};

/// `natlabb waf-logg`: programmet som skriver händelseloggen.
pub const LOG_COMMAND: &str = "waf-logg";
/// `$0` i skriptet som skriver filerna.
pub const SETUP_NAME: &str = "natlabb-waf";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-waf-start";
/// Händelseloggen.
pub const EVENT_LOG: &str = "waf.log";
/// ModSecurity-modulen i paketet `libnginx-mod-http-modsecurity`.
pub const MODULE: &str = "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so";
/// CRS-reglerna i paketet `modsecurity-crs`.
pub const RULES_DIR: &str = "/usr/share/modsecurity-crs/rules";
/// Händelseloggen roteras när den är större än så här.
const EVENT_MAX: u64 = 524_288;
/// Råloggarna töms när de är större än så här.
const RAW_MAX: u64 = 262_144;
/// Längsta raden som tolkas.
const LINE_MAX: usize = 65_536;
/// Så långt är varje del av en fil som argument (`allow` tar högst 4096).
const CHUNK: usize = 4000;
/// Flest spärrade sökvägar, källnät och avstängda regler.
const MAX_PATHS: usize = 20;
const MAX_NETS: usize = 20;
const MAX_DISABLED: usize = 60;
/// Metoderna som går att välja bland.
pub const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Vad som händer när en regel träffar.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum WafMode {
    /// Svara 403 med en egen sida.
    #[default]
    Block,
    /// Bara logga; allt släpps igenom.
    Detect,
}

impl WafMode {
    pub const ALL: [WafMode; 2] = [WafMode::Detect, WafMode::Block];

    pub fn label(self) -> &'static str {
        match self {
            WafMode::Block => "Blockera",
            WafMode::Detect => "Upptäck",
        }
    }

    pub fn is_default(&self) -> bool {
        *self == WafMode::Block
    }
}

fn zero8(v: &u8) -> bool {
    *v == 0
}
fn zero16(v: &u16) -> bool {
    *v == 0
}
fn zero32(v: &u32) -> bool {
    *v == 0
}

/// Webbrandväggens inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct WafConfig {
    #[serde(default, skip_serializing_if = "WafMode::is_default")]
    pub mode: WafMode,
    /// Paranoianivå 1-4. 0 = 1.
    #[serde(default, skip_serializing_if = "zero8")]
    pub paranoia: u8,
    /// Så många poäng stoppar en begäran. 0 = 5 (en allvarlig träff).
    #[serde(default, skip_serializing_if = "zero16")]
    pub threshold: u16,
    /// Avstängda regler (regelnummer).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<u32>,
    /// Tillåtna metoder. Tomt = reglernas vanliga (GET, HEAD, POST, OPTIONS).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Största begäran i KiB. 0 = 1024.
    #[serde(default, skip_serializing_if = "zero32")]
    pub max_body_kb: u32,
    /// Sökvägar som aldrig släpps igenom, t.ex. `/backup`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_paths: Vec<String>,
    /// Bara de här näten får öppna `/admin`. Tomt = alla.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admin_nets: Vec<String>,
    /// Begäranden per sekund och klient. 0 = ingen gräns.
    #[serde(default, skip_serializing_if = "zero16")]
    pub rate: u16,
    /// Servrarna bakom tar bara emot porten från webbrandväggen (nftables).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protect: bool,
}

impl WafConfig {
    pub fn paranoia(&self) -> u8 {
        self.paranoia.clamp(1, 4)
    }

    pub fn threshold(&self) -> u16 {
        match self.threshold {
            0 => 5,
            v => v.min(1000),
        }
    }

    pub fn max_body_kb(&self) -> u32 {
        match self.max_body_kb {
            0 => 1024,
            v => v.min(16_384),
        }
    }
}

/// Inställningarna (standard när de saknas).
pub fn config_of(s: &Service) -> WafConfig {
    s.waf.as_deref().cloned().unwrap_or_default()
}

pub fn is_waf(s: &Service) -> bool {
    s.kind == ServiceKind::Waf
}

/// Webbrandväggarna i ritningen: nod och tjänstens nummer.
pub fn wafs(t: &Topology) -> Vec<(&Node, usize)> {
    t.nodes
        .iter()
        .filter(|n| n.creates_netns())
        .flat_map(|n| {
            n.ns.services
                .iter()
                .enumerate()
                .filter(|(_, s)| is_waf(s))
                .map(move |(i, _)| (n, i))
        })
        .collect()
}

/// Är programmen installerade?
pub fn installed() -> bool {
    crate::deps::find_in_path("nginx").is_some()
        && std::path::Path::new(MODULE).is_file()
        && std::path::Path::new(RULES_DIR).is_dir()
}

/// Får regeln stängas av? Bara CRS-reglerna för begäran och de egna. Reglerna
/// som startar CRS (901) och som räknar poängen (949, 959, 98x) går inte, för
/// då stoppas ingenting längre.
pub fn rule_ok(id: u32) -> bool {
    (910_000..949_000).contains(&id) || (1001..=1004).contains(&id)
}

/// En spärrad sökväg: börjar med `/` och har bara säkra tecken.
pub fn path_ok(p: &str) -> bool {
    p.len() > 1
        && p.len() <= 100
        && p.starts_with('/')
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '.' | '-'))
}

fn paths(c: &WafConfig) -> Vec<&str> {
    c.blocked_paths
        .iter()
        .map(|p| p.trim())
        .filter(|p| path_ok(p))
        .take(MAX_PATHS)
        .collect()
}

fn nets(c: &WafConfig) -> Vec<String> {
    c.admin_nets
        .iter()
        .filter_map(|n| crate::postgres::network_ok(n.trim()))
        .take(MAX_NETS)
        .collect()
}

fn methods(c: &WafConfig) -> Vec<&'static str> {
    METHODS
        .into_iter()
        .filter(|m| c.methods.iter().any(|x| x.eq_ignore_ascii_case(m)))
        .collect()
}

fn disabled(c: &WafConfig) -> Vec<u32> {
    let mut v: Vec<u32> = c.disabled.iter().copied().filter(|i| rule_ok(*i)).collect();
    v.sort_unstable();
    v.dedup();
    v.truncate(MAX_DISABLED);
    v
}

/// Servern bakom som den skrivs i `upstream`.
fn upstream(b: &Backend) -> Option<String> {
    Some(match b.address.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => format!("{a}:{}", b.port()),
        IpAddr::V6(a) => format!("[{a}]:{}", b.port()),
    })
}

/// ModSecurity-inställningarna för tjänst `index` på `n`.
pub fn rules_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let c = config_of(s);
    let d = crate::services::paths_of(&n.name, s, index).dir;
    let engine = match c.mode {
        WafMode::Block => "On",
        WafMode::Detect => "DetectionOnly",
    };
    let mut o = format!(
        "# Nätlabb: ModSecurity på {node}.\n\
         SecRuleEngine {engine}\n\
         SecRequestBodyAccess On\n\
         SecRequestBodyLimit 16777216\n\
         SecRequestBodyNoFilesLimit 1048576\n\
         SecRequestBodyLimitAction ProcessPartial\n\
         SecResponseBodyAccess Off\n\
         SecTmpDir {d}/tmp/body\n\
         SecDataDir {d}/tmp/body\n\
         SecAuditEngine RelevantOnly\n\
         SecAuditLogRelevantStatus \"^(?:5|4(?!04))\"\n\
         SecAuditLogParts AHZ\n\
         SecAuditLogType Serial\n\
         SecAuditLogFormat JSON\n\
         SecAuditLog {d}/audit.log\n\
         SecDefaultAction \"phase:1,log,auditlog,pass\"\n\
         SecDefaultAction \"phase:2,log,auditlog,pass\"\n\
         SecAction \"id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level={p}\"\n\
         SecAction \"id:900110,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold={th},setvar:tx.outbound_anomaly_score_threshold=4\"\n",
        node = n.name,
        p = c.paranoia(),
        th = c.threshold(),
    );
    let methods = methods(&c);
    if !methods.is_empty() {
        o.push_str(&format!(
            "SecAction \"id:900200,phase:1,nolog,pass,t:none,setvar:'tx.allowed_methods={}'\"\n",
            methods.join(" ")
        ));
    }
    o.push_str("SecAction \"id:900990,phase:1,nolog,pass,t:none,setvar:tx.crs_setup_version=335\"\n");
    let deny = "phase:1,deny,status:403,log,auditlog,severity:CRITICAL,t:none";
    if !methods.is_empty() {
        o.push_str(&format!(
            "SecRule REQUEST_METHOD \"!@rx ^(?:{})$\" \"id:1003,{deny},msg:'Metoden är inte tillåten'\"\n",
            methods.join("|")
        ));
    }
    for (i, p) in paths(&c).iter().enumerate() {
        // Ett nummer per regel i ModSecurity; 1001 stänger av alla.
        o.push_str(&format!(
            "SecRule REQUEST_FILENAME \"@beginsWith {}\" \"id:{},{deny},t:urlDecodeUni,t:normalizePath,t:lowercase,tag:'nl-1001',msg:'Spärrad sökväg'\"\n",
            p.to_ascii_lowercase(),
            100_100 + i
        ));
    }
    let nets = nets(&c);
    if !c.admin_nets.is_empty() {
        // Utan ett giltigt nät släpps ingen in.
        let list = if nets.is_empty() {
            "255.255.255.255/32".to_string()
        } else {
            nets.join(",")
        };
        o.push_str(&format!(
            "SecRule REQUEST_FILENAME \"@rx ^/admin(?:/|$)\" \"id:1002,{deny},t:urlDecodeUni,t:normalizePath,t:lowercase,msg:'Adminsidan från fel nät',chain\"\n\
             \x20   SecRule REMOTE_ADDR \"!@ipMatch {list}\" \"t:none\"\n"
        ));
    }
    // I upptäcktsläget stoppar nginx inte för stora begäranden; regeln loggar.
    if c.mode == WafMode::Detect {
        o.push_str(&format!(
            "SecRule REQUEST_HEADERS:Content-Length \"@gt {}\" \"id:1004,{deny},msg:'För stor begäran'\"\n",
            u64::from(c.max_body_kb()) * 1024
        ));
    }
    o.push_str(&format!("Include {RULES_DIR}/*.conf\n"));
    // Labbet nås oftast med IP-adressen. Regeln om det skulle ge poäng på
    // varje begäran.
    o.push_str("SecRuleRemoveById 920350\n");
    for id in disabled(&c) {
        if id == 1001 {
            o.push_str("SecRuleRemoveByTag \"nl-1001\"\n");
        } else {
            o.push_str(&format!("SecRuleRemoveById {id}\n"));
        }
    }
    o
}

/// nginx.conf för tjänst `index` på `n`.
pub fn nginx_conf(t: &Topology, n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let c = config_of(s);
    let p = crate::services::paths_of(&n.name, s, index);
    let d = &p.dir;
    // Kroppen i svaret byts bara när nginx själv svarade (ingen server bakom).
    let page = |name: &str, code: &str, head: &str, text: &str| {
        format!(
            "    map $upstream_status ${name} {{\n\
             \x20       \"\" \"<h1>{head}</h1><p>{text} Id: $request_id</p>\";\n\
             \x20       default \"<center><h1>{code}</h1></center>\";\n\
             \x20   }}\n"
        )
    };
    let mut o = format!(
        "# Nätlabb: webbrandvägg på {node}.\n\
         load_module {MODULE};\n\
         user nobody nogroup;\n\
         worker_processes 1;\n\
         pid {pid};\n\
         error_log {error} crit;\n\
         events {{\n    worker_connections 256;\n}}\n\
         http {{\n\
         \x20   charset utf-8;\n\
         \x20   server_tokens off;\n\
         \x20   client_body_temp_path {d}/tmp/body;\n\
         \x20   proxy_temp_path {d}/tmp/proxy;\n\
         \x20   fastcgi_temp_path {d}/tmp/fastcgi;\n\
         \x20   uwsgi_temp_path {d}/tmp/uwsgi;\n\
         \x20   scgi_temp_path {d}/tmp/scgi;\n\
         \x20   log_format nltakt escape=json '{{\"id\":\"$request_id\",\"kalla\":\"$remote_addr\",\
         \"metod\":\"$request_method\",\"sokvag\":\"$uri\",\"status\":$status,\"takt\":\"$limit_req_status\"}}';\n\
         \x20   access_log {log};\n\
         \x20   access_log {d}/takt.log nltakt;\n",
        node = n.name,
        pid = p.pid,
        error = p.error,
        log = p.log,
    );
    o.push_str(&page(
        "nl_403",
        "403 Forbidden",
        "Spärrad av webbrandväggen",
        "Begäran stoppades. Uppge numret om det är fel.",
    ));
    o.push_str(&page(
        "nl_429",
        "429 Too Many Requests",
        "För många begäranden",
        "Vänta en stund och försök igen.",
    ));
    o.push_str(&page(
        "nl_413",
        "413 Request Entity Too Large",
        "För stor begäran",
        "Skicka en mindre fil.",
    ));
    if c.rate > 0 {
        o.push_str(&format!(
            "    limit_req_zone $binary_remote_addr zone=nl:1m rate={}r/s;\n",
            c.rate
        ));
    }
    o.push_str("    upstream bakom {\n");
    let servers: Vec<String> = s.backends.iter().filter_map(upstream).collect();
    for x in &servers {
        o.push_str(&format!("        server {x};\n"));
    }
    if servers.is_empty() {
        // nginx kräver en server; utan någon svarar brandväggen 502.
        o.push_str("        server 127.0.0.1:9 down;\n");
    }
    o.push_str("    }\n    server {\n");
    let v6 = t.ipv6_on(n.id);
    let mut listen = |port: u16, extra: &str| {
        o.push_str(&format!("        listen {port}{extra};\n"));
        if v6 {
            o.push_str(&format!("        listen [::]:{port}{extra};\n"));
        }
    };
    listen(crate::services::port(s), "");
    if s.https {
        listen(crate::webcert::HTTPS_PORT, " ssl");
        o.push_str(&format!(
            "        ssl_certificate {d}/tls/web.pem;\n\
             \x20       ssl_certificate_key {d}/tls/web.key;\n"
        ));
    }
    // Svarets text byts i samma anrop: en omdirigering till en egen sida
    // skulle få ModSecurity att tappa loggen över vilka regler som träffade.
    o.push_str(&format!(
        "        modsecurity on;\n\
         \x20       modsecurity_rules_file {d}/rules.conf;\n\
         \x20       modsecurity_transaction_id $request_id;\n\
         \x20       sub_filter '<center><h1>403 Forbidden</h1></center>' $nl_403;\n\
         \x20       sub_filter '<center><h1>429 Too Many Requests</h1></center>' $nl_429;\n\
         \x20       sub_filter '<center><h1>413 Request Entity Too Large</h1></center>' $nl_413;\n"
    ));
    o.push_str(&match c.mode {
        WafMode::Block => format!("        client_max_body_size {}k;\n", c.max_body_kb()),
        WafMode::Detect => "        client_max_body_size 16m;\n".to_string(),
    });
    if c.rate > 0 {
        o.push_str(&format!(
            "        limit_req zone=nl burst={} nodelay;\n\
             \x20       limit_req_status 429;\n",
            c.rate.saturating_mul(2)
        ));
        if c.mode == WafMode::Detect {
            o.push_str("        limit_req_dry_run on;\n");
        }
    }
    o.push_str(
        "        location / {\n\
         \x20           proxy_pass http://bakom;\n\
         \x20           proxy_set_header Host $http_host;\n\
         \x20           proxy_set_header X-Forwarded-For $remote_addr;\n\
         \x20           proxy_set_header Accept-Encoding \"\";\n\
         \x20       }\n\
         \x20   }\n\
         }\n",
    );
    o
}

/// Skriptet som skriver filerna. Argument: katalogen och sedan två filer, var
/// och en som antalet delar följt av delarna (base64).
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver webbrandväggens filer.
set -e
d="$1"
shift
umask 022
mkdir -p "$d/tmp" "$d/logg"
chown root "$d" "$d/tmp" "$d/logg"
chmod 755 "$d" "$d/tmp"
for x in body proxy fastcgi uwsgi scgi; do
    mkdir -p "$d/tmp/$x"
    chown -h nobody "$d/tmp/$x"
done
for f in service.conf rules.conf; do
    n="$1"
    shift
    : > "$d/logg/b64"
    while [ "$n" -gt 0 ]; do
        printf '%s' "$1" >> "$d/logg/b64"
        shift
        n=$((n - 1))
    done
    base64 -d < "$d/logg/b64" > "$d/$f"
done
rm -f "$d/logg/b64"
umask 077
for f in audit.log takt.log waf.log waf.log.1 access.log error.log; do
    [ -f "$d/$f" ] || : > "$d/$f"
done
"#
}

/// argv (utan `ip netns exec`) som skriver filerna.
pub fn setup_argv(t: &Topology, n: &Node, index: usize) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    let mut v: Vec<String> = ["sh", "-c", setup_script(), SETUP_NAME]
        .map(String::from)
        .to_vec();
    v.push(p.dir);
    for text in [nginx_conf(t, n, index), rules_conf(n, index)] {
        let b64 = crate::services::base64(&text);
        let parts: Vec<String> = b64
            .as_bytes()
            .chunks(CHUNK)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        v.push(parts.len().to_string());
        v.extend(parts);
    }
    v
}

/// Får setup-skriptet argumenten (efter `$0`)?
pub fn setup_args_ok(args: &[String]) -> bool {
    let Some((dir, mut rest)) = args.split_first() else {
        return false;
    };
    if !crate::services::dir_ok(dir) {
        return false;
    }
    for _ in 0..2 {
        let Some((n, tail)) = rest.split_first() else {
            return false;
        };
        let Ok(n) = n.parse::<usize>() else {
            return false;
        };
        if n == 0 || n > tail.len() {
            return false;
        }
        let ok = tail[..n].iter().all(|p| {
            p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        });
        if !ok {
            return false;
        }
        rest = &tail[n..];
    }
    rest.is_empty()
}

/// Startskriptet för nginx.
pub fn start_script() -> &'static str {
    "#!/bin/sh\n\
     # Nätlabb: startar webbrandväggen.\n\
     set -e\n\
     nginx -c \"$1/service.conf\" -p \"$1/\" -e \"$1/error.log\"\n"
}

/// argv (utan `ip netns exec`) som startar nginx.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    ["sh", "-c", start_script(), START_NAME, &p.dir]
        .map(String::from)
        .to_vec()
}

/// argv som startar logg-programmet.
pub fn log_argv(n: &Node, index: usize) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    vec![crate::rstpd::exe(), LOG_COMMAND.into(), format!("{}/logg", p.dir)]
}

/// Får logg-programmet argumentet?
pub fn log_args_ok(args: &[String]) -> bool {
    matches!(args, [d] if d.strip_suffix("/logg").is_some_and(crate::services::dir_ok))
}

// ---- Händelserna ----

/// En händelse i `waf.log`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Event {
    pub tid: String,
    pub klient: String,
    pub metod: String,
    pub sokvag: String,
    /// Den viktigaste regeln; 0 för takt och storlek.
    pub regel: u32,
    /// Alla regler som träffade, utom de som bara räknar poängen.
    pub regler: Vec<u32>,
    pub vad: String,
    pub allvar: String,
    pub poang: u32,
    pub blockerad: bool,
    pub status: u16,
    pub id: String,
}

impl Event {
    /// En rad för kommandoraden.
    pub fn line(&self) -> String {
        let what = if self.blockerad { "stoppad" } else { "släppt" };
        format!(
            "{} {what} {} {} {} regel {} ({}): {}",
            self.tid, self.klient, self.metod, self.sokvag, self.regel, self.allvar, self.vad
        )
    }
}

fn clean(s: &str, max: usize) -> String {
    let mut s = crate::syslog::clean(s);
    if let Some((i, _)) = s.char_indices().nth(max) {
        s.truncate(i);
    }
    s
}

/// Sökvägen utan frågesträngen, som kan innehålla lösenord.
fn path_of(uri: &str) -> String {
    clean(uri.split(['?', '#']).next().unwrap_or(""), 200)
}

fn severity(n: u8) -> &'static str {
    match n {
        0..=2 => "kritisk",
        3 => "fel",
        4 => "varning",
        _ => "notis",
    }
}

/// En rad ur ModSecuritys `audit.log`. `None` utan träffade regler.
pub fn from_audit(line: &str, tid: &str) -> Option<Event> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let t = v.get("transaction")?;
    let text = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
    let messages = t.get("messages")?.as_array()?;
    let status = t["response"]["http_code"].as_u64().unwrap_or(0) as u16;
    let on = t["producer"]["secrules_engine"].as_str() == Some("Enabled");
    let mut e = Event {
        tid: tid.to_string(),
        klient: clean(&text(&t["client_ip"]), 45),
        metod: clean(&text(&t["request"]["method"]), 10),
        sokvag: path_of(&text(&t["request"]["uri"])),
        status,
        id: clean(&text(&t["unique_id"]), 40),
        ..Event::default()
    };
    let mut stopped = false;
    // Den allvarligaste regeln (lägst tal) visas.
    let mut worst = u8::MAX;
    for m in messages {
        let d = &m["details"];
        let Some(mut id) = d["ruleId"].as_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let msg = text(&m["message"]);
        if matches!(id / 1000, 949 | 959 | 980) {
            stopped = true;
            if let Some((_, score)) = msg.split_once("Total Score: ") {
                e.poang = score
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .unwrap_or(e.poang);
            }
            continue;
        }
        // De spärrade sökvägarna har var sitt nummer men visas som 1001.
        if (100_100..100_100 + MAX_PATHS as u32).contains(&id) {
            id = 1001;
        }
        if (1001..=1004).contains(&id) {
            stopped = true;
        }
        if e.regler.contains(&id) {
            continue;
        }
        let n: u8 = d["severity"].as_str().and_then(|s| s.parse().ok()).unwrap_or(5);
        if n < worst {
            worst = n;
            e.regel = id;
            e.vad = clean(&msg, 120);
            e.allvar = severity(n).into();
        }
        if e.regler.len() < 20 {
            e.regler.push(id);
        }
    }
    if e.regler.is_empty() {
        return None;
    }
    e.blockerad = on && stopped && matches!(status, 403 | 413);
    Some(e)
}

/// En rad ur `takt.log`: bara takt- och storleksgränsen blir händelser.
pub fn from_access(line: &str, tid: &str) -> Option<Event> {
    #[derive(Deserialize)]
    struct Row {
        id: String,
        kalla: String,
        metod: String,
        sokvag: String,
        status: u16,
        takt: String,
    }
    let r: Row = serde_json::from_str(line).ok()?;
    let (vad, blockerad) = match (r.takt.as_str(), r.status) {
        ("REJECTED", _) => ("För många begäranden", true),
        ("REJECTED_DRY_RUN", _) => ("För många begäranden", false),
        (_, 413) => ("För stor begäran", true),
        _ => return None,
    };
    Some(Event {
        tid: tid.to_string(),
        klient: clean(&r.kalla, 45),
        metod: clean(&r.metod, 10),
        sokvag: path_of(&r.sokvag),
        vad: vad.into(),
        allvar: "varning".into(),
        blockerad,
        status: r.status,
        id: clean(&r.id, 40),
        ..Event::default()
    })
}

/// Händelserna i en `waf.log`.
pub fn parse_events(text: &str) -> Vec<Event> {
    text.lines()
        .filter(|l| l.len() <= LINE_MAX)
        .filter_map(|l| serde_json::from_str::<Event>(l).ok())
        .map(|e| Event {
            tid: clean(&e.tid, 30),
            klient: clean(&e.klient, 45),
            metod: clean(&e.metod, 10),
            sokvag: clean(&e.sokvag, 200),
            vad: clean(&e.vad, 120),
            allvar: clean(&e.allvar, 10),
            id: clean(&e.id, 40),
            ..e
        })
        .collect()
}

/// Antal träffar per regel: (regel, vad, antal, varav stoppade), flest först.
pub fn stats(events: &[Event]) -> Vec<(u32, String, u32, u32)> {
    let mut out: Vec<(u32, String, u32, u32)> = Vec::new();
    for e in events {
        for id in &e.regler {
            let i = out.iter().position(|x| x.0 == *id).unwrap_or_else(|| {
                out.push((*id, String::new(), 0, 0));
                out.len() - 1
            });
            if e.regel == *id && out[i].1.is_empty() {
                out[i].1 = e.vad.clone();
            }
            out[i].2 += 1;
            out[i].3 += u32::from(e.blockerad);
        }
    }
    out.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    out
}

/// argv som läser de senaste händelserna.
pub fn events_argv(n: &Node, index: usize, lines: u32) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    vec![
        "tail".into(),
        "-n".into(),
        lines.min(2000).to_string(),
        format!("{}/{EVENT_LOG}", p.dir),
    ]
}

/// Händelserna från alla webbrandväggar i det byggda nätet (nyaste sist).
pub fn read_events(t: &Topology, lines: u32, run: &crate::speedtest::Runner) -> Result<Vec<Event>, String> {
    let all = wafs(t);
    if all.is_empty() {
        return Err("Det finns ingen webbrandvägg i ritningen.".into());
    }
    let mut out = Vec::new();
    for (n, i) in all {
        let cancel = AtomicBool::new(false);
        let o = run(&events_argv(n, i, lines), Duration::from_secs(10), &cancel);
        if o.code != Some(0) {
            return Err(format!(
                "Händelseloggen på {} går inte att läsa. Är nätet byggt?",
                n.name
            ));
        }
        out.extend(parse_events(&o.stdout));
    }
    out.sort_by(|a, b| a.tid.cmp(&b.tid));
    Ok(out)
}

/// Stänger av (eller slår på) regeln `id` på alla webbrandväggar.
pub fn set_rule(t: &mut Topology, id: u32, off: bool) -> bool {
    if !rule_ok(id) {
        return false;
    }
    let mut changed = false;
    for n in &mut t.nodes {
        for s in n.ns.services.iter_mut().filter(|s| is_waf(s)) {
            let c = s.waf.get_or_insert_default();
            if off && !c.disabled.contains(&id) && c.disabled.len() < MAX_DISABLED {
                c.disabled.push(id);
                c.disabled.sort_unstable();
                changed = true;
            } else if !off && c.disabled.contains(&id) {
                c.disabled.retain(|x| *x != id);
                changed = true;
            }
        }
    }
    changed
}

// ---- Prova ----

/// En ofarlig provbegäran mot labbets egen webbrandvägg. Listan är fast.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Check {
    pub key: &'static str,
    pub label: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    /// Ska reglerna reagera på den?
    pub bad: bool,
}

pub const CHECKS: [Check; 4] = [
    Check {
        key: "vanlig",
        label: "Vanlig sida",
        method: "GET",
        path: "/",
        bad: false,
    },
    Check {
        key: "citat",
        label: "Sökruta med citattecken",
        method: "GET",
        path: "/sok?q=%27%20OR%20%271%27%3D%271",
        bad: true,
    },
    Check {
        key: "punkter",
        label: "Sökväg med ../",
        method: "GET",
        path: "/visa?fil=../../etc/passwd",
        bad: true,
    },
    Check {
        key: "metod",
        label: "Otillåten metod",
        method: "DELETE",
        path: "/",
        bad: true,
    },
];

/// Vad ett prov gav.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Probe {
    pub check: String,
    pub request: String,
    /// HTTP-status, 0 när inget svar kom.
    pub status: u16,
    pub blocked: bool,
    pub expected_blocked: bool,
    /// Felet från curl, när inget svar kom.
    pub error: String,
}

impl Probe {
    pub fn ok(&self) -> bool {
        self.status != 0 && self.blocked == self.expected_blocked
    }

    pub fn line(&self) -> String {
        let want = if self.expected_blocked {
            "stoppas"
        } else {
            "släpps"
        };
        let got = match (self.status, self.blocked) {
            (0, _) => return format!("{}: inget svar ({}).", self.check, self.error),
            (_, true) => "stoppad",
            _ => "släppt",
        };
        format!("{}: {got} (svar {}). Väntat: {want}.", self.check, self.status)
    }
}

/// argv för en provbegäran från datorn i namnrymden `ns`.
pub fn probe_argv(ns: &str, addr: IpAddr, port: u16, https: bool, check: &Check) -> Vec<String> {
    let host = match addr {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    };
    let scheme = if https { "https" } else { "http" };
    let mut v: Vec<String> = [
        "ip",
        "netns",
        "exec",
        ns,
        "curl",
        "-sS",
        "--noproxy",
        "*",
        "--max-time",
        "10",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-X",
        check.method,
    ]
    .map(String::from)
    .to_vec();
    v.push(format!("{scheme}://{host}:{port}{}", check.path));
    v
}

/// Datorerna proven går att köra från.
pub fn clients(t: &Topology, waf: NodeId) -> Vec<&Node> {
    t.nodes
        .iter()
        .filter(|n| {
            n.id != waf
                && n.creates_netns()
                && n.netns().is_some()
                && n.ns.services.is_empty()
                && crate::services::node_addr(t, n).is_some()
        })
        .collect()
}

/// Kör hela provlistan från datorn `from` (annars den första) mot
/// webbrandväggen `waf` (annars den första).
pub fn probe(
    t: &Topology,
    waf: Option<&str>,
    from: Option<&str>,
    run: &crate::speedtest::Runner,
) -> Result<Vec<Probe>, String> {
    let (n, i) = wafs(t)
        .into_iter()
        .find(|(n, _)| waf.is_none_or(|w| n.name == w))
        .ok_or("Det finns ingen webbrandvägg i ritningen.")?;
    let s = &n.ns.services[i];
    let c = config_of(s);
    let addr: IpAddr = crate::services::node_addr(t, n)
        .and_then(|a| a.parse().ok())
        .ok_or("Webbrandväggen har ingen IP-adress.")?;
    let pc = clients(t, n.id)
        .into_iter()
        .find(|p| from.is_none_or(|f| p.name == f))
        .ok_or("Det finns ingen sådan dator att prova från.")?;
    let ns = pc.netns().unwrap_or(&pc.name);
    let port = if s.https {
        crate::webcert::HTTPS_PORT
    } else {
        crate::services::port(s)
    };
    let mut out = Vec::new();
    for check in &CHECKS {
        let cancel = AtomicBool::new(false);
        let o = run(
            &probe_argv(ns, addr, port, s.https, check),
            Duration::from_secs(20),
            &cancel,
        );
        let status: u16 = o.stdout.trim().parse().unwrap_or(0);
        let allowed_delete = check.method == "DELETE" && methods(&c).contains(&"DELETE");
        out.push(Probe {
            check: check.label.to_string(),
            request: format!("{} {}", check.method, check.path),
            status,
            blocked: matches!(status, 403 | 413 | 429),
            expected_blocked: check.bad && c.mode == WafMode::Block && !allowed_delete,
            error: if status == 0 {
                clean(o.stderr.lines().next().unwrap_or("inget svar"), 120)
            } else {
                String::new()
            },
        });
    }
    Ok(out)
}

// ---- Servrarna bakom ----

/// Noden med adressen `addr`.
pub fn node_with(t: &Topology, addr: IpAddr) -> Option<&Node> {
    t.nodes
        .iter()
        .filter(|n| n.creates_netns())
        .find(|n| crate::zerotrust::node_addrs(t, n).contains(&addr))
}

/// Portar och adresser som skyddet på `backend` släpper in.
pub fn protection(t: &Topology, backend: NodeId) -> Vec<(u16, Vec<IpAddr>)> {
    let mut out = Vec::new();
    for (n, i) in wafs(t) {
        let s = &n.ns.services[i];
        if !config_of(s).protect || n.id == backend {
            continue;
        }
        for b in &s.backends {
            let hit = b
                .address
                .trim()
                .parse()
                .ok()
                .and_then(|a| node_with(t, a))
                .is_some_and(|x| x.id == backend);
            if hit {
                out.push((b.port(), crate::zerotrust::node_addrs(t, n)));
            }
        }
    }
    out
}

/// Varningar om ritningen: (nod, meddelande).
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for (n, i) in wafs(t) {
        let s = &n.ns.services[i];
        let c = config_of(s);
        let mut warn = |m: String| out.push((n.id, m));
        if !installed() {
            warn(format!(
                "Webbrandväggen på {} behöver libnginx-mod-http-modsecurity och modsecurity-crs, \
                 och något av dem är inte installerat.",
                n.name
            ));
        }
        if s.backends.is_empty() {
            warn("Webbrandväggen har ingen server bakom sig, så den svarar bara med fel.".into());
        }
        for b in &s.backends {
            let Ok(a) = b.address.trim().parse::<IpAddr>() else {
                warn(format!(
                    "\"{}\" är inte en giltig adress för en server, så den lämnas bort.",
                    b.address
                ));
                continue;
            };
            let Some(x) = node_with(t, a) else {
                warn(format!("Ingen enhet i ritningen har adressen {a}."));
                continue;
            };
            let web =
                x.ns.services
                    .iter()
                    .any(|w| w.kind == ServiceKind::Web && crate::services::port(w) == b.port());
            if !web {
                warn(format!("{} har ingen webbserver på port {}.", x.name, b.port()));
            }
            if x.id == n.id {
                continue;
            }
            if !c.protect {
                warn(format!(
                    "{} kan nås direkt, förbi webbrandväggen. Slå på \"Skydda servrarna\".",
                    x.name
                ));
            }
        }
        for p in c.blocked_paths.iter().filter(|p| !path_ok(p.trim())) {
            warn(format!(
                "Sökvägen \"{p}\" går inte att spärra (den ska börja med / och ha bara a-z, 0-9, / . _ -)."
            ));
        }
        for net in &c.admin_nets {
            if crate::postgres::network_ok(net.trim()).is_none() {
                warn(format!("\"{net}\" är inte ett giltigt nät."));
            }
        }
        for m in &c.methods {
            if !METHODS.iter().any(|x| x.eq_ignore_ascii_case(m)) {
                warn(format!("\"{m}\" är ingen metod som går att välja."));
            }
        }
        for id in c.disabled.iter().filter(|id| !rule_ok(**id)) {
            warn(format!("Regel {id} går inte att stänga av."));
        }
    }
    out
}

// ---- Logg-programmet ----

struct Tail {
    file: File,
    at: u64,
    rest: Vec<u8>,
}

impl Tail {
    fn open(path: &str) -> std::io::Result<Tail> {
        Ok(Tail {
            file: OpenOptions::new().read(true).write(true).open(path)?,
            at: 0,
            rest: Vec::new(),
        })
    }

    /// Hela rader som tillkommit. Filen töms när den vuxit för stor; nginx
    /// skriver alltid sist i filen (O_APPEND).
    fn lines(&mut self) -> std::io::Result<Vec<String>> {
        let len = self.file.metadata()?.len();
        if len < self.at {
            self.at = 0;
            self.rest.clear();
        }
        self.file.seek(SeekFrom::Start(self.at))?;
        let mut buf = Vec::new();
        (&mut self.file).take(1 << 20).read_to_end(&mut buf)?;
        self.at += buf.len() as u64;
        self.rest.extend(buf);
        let mut out = Vec::new();
        while let Some(i) = self.rest.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.rest.drain(..=i).collect();
            if line.len() <= LINE_MAX {
                out.push(String::from_utf8_lossy(&line).trim_end().to_string());
            }
        }
        if self.rest.len() > LINE_MAX {
            self.rest.clear();
        }
        if self.at > RAW_MAX && self.at >= len {
            self.file.set_len(0)?;
            self.at = 0;
        }
        Ok(out)
    }
}

/// Klockan nu, t.ex. `2027-01-01T16:11:14`.
fn now() -> String {
    // SAFETY: time och localtime_r skriver bara i det vi ger dem.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        tm
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Lämnar root för `nobody`.
fn drop_privileges() -> anyhow::Result<()> {
    const NOBODY: u32 = 65534;
    // SAFETY: anropen tar bara tal och en tom grupplista.
    unsafe {
        if libc::geteuid() == 0
            && (libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(NOBODY, NOBODY, NOBODY) != 0
                || libc::setresuid(NOBODY, NOBODY, NOBODY) != 0)
        {
            anyhow::bail!("kunde inte lämna root");
        }
    }
    Ok(())
}

/// Finns processen `pid`? Root-processen syns även för `nobody`.
fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 skickar ingenting.
    pid > 1
        && (unsafe { libc::kill(pid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

/// `natlabb waf-logg KATALOG/logg`: går i bakgrunden och skriver händelserna
/// så länge webbrandväggen kör.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    if !log_args_ok(args) {
        anyhow::bail!("{LOG_COMMAND} KATALOG/logg");
    }
    let logg = &args[0];
    let dir = logg.strip_suffix("/logg").unwrap_or(logg);
    let pid: i32 = std::fs::read_to_string(format!("{dir}/service.pid"))?
        .trim()
        .parse()?;
    let mut audit = Tail::open(&format!("{dir}/audit.log"))?;
    let mut takt = Tail::open(&format!("{dir}/takt.log"))?;
    let open = |name: &str| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("{dir}/{name}"))
    };
    let mut events = open(EVENT_LOG)?;
    let mut old = open("waf.log.1")?;
    // SAFETY: programmet har en enda tråd, så fork är säkert.
    match unsafe { libc::fork() } {
        -1 => anyhow::bail!("kunde inte starta i bakgrunden"),
        0 => {}
        child => {
            std::fs::write(format!("{logg}/service.pid"), format!("{child}\n"))?;
            return Ok(());
        }
    }
    // SAFETY: byter session och kopplar loss in- och utdata.
    unsafe {
        libc::setsid();
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null >= 0 {
            for fd in 0..3 {
                libc::dup2(null, fd);
            }
        }
    }
    drop_privileges()?;
    loop {
        // Efter att nginx har gått läses det sista en gång till.
        let running = alive(pid);
        let tid = now();
        let mut found: Vec<Event> = audit
            .lines()?
            .iter()
            .filter_map(|l| from_audit(l, &tid))
            .collect();
        found.extend(takt.lines()?.iter().filter_map(|l| from_access(l, &tid)));
        // Högst så här många i taget, så att en ström inte fyller disken.
        found.truncate(200);
        for e in found {
            let mut line = serde_json::to_string(&e)?;
            line.push('\n');
            let len = events.seek(SeekFrom::End(0))?;
            if len + line.len() as u64 > EVENT_MAX {
                let mut keep = Vec::new();
                events.seek(SeekFrom::Start(0))?;
                (&mut events).take(EVENT_MAX).read_to_end(&mut keep)?;
                old.set_len(0)?;
                old.seek(SeekFrom::Start(0))?;
                old.write_all(&keep)?;
                events.set_len(0)?;
                events.seek(SeekFrom::Start(0))?;
            }
            events.write_all(line.as_bytes())?;
        }
        if !running {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[cfg(test)]
#[path = "waf_tests.rs"]
mod tests;
