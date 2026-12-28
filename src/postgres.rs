//! Databasserver i labben: PostgreSQL.
//!
//! En databasserver är en vanlig L3-nod med `ns.services`, som webbservern i
//! `crate::services`. Nätlabb skapar en egen databaskluster i tjänstens katalog
//! med `initdb` som användaren `postgres`, skriver en egen `postgresql.conf` och
//! `pg_hba.conf` och startar servern inuti nodens namnrymd:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     service.conf   postgresql.conf (port, lyssnande adresser och filer)
//!     pg_hba.conf    vilka nät som får ansluta
//!     init.sql       skapar användaren och databasen
//!     start.sql      användarens SQL, som körs vid varje start
//!     data/          databasklustern (initdb)
//!     service.pid    pid-filen som stoppet och liveinfon läser
//!     error.log      serverns logg
//! ```
//!
//! PostgreSQL får inte köras som root, så starten byter användare med
//! `setpriv --reuid=postgres` (den byter användare och kör programmet direkt,
//! så att pid-filen pekar på själva serverprocessen). Konfigurationen skapas av
//! ett fast skalskript med base64-kodat innehåll, precis som för de andra
//! tjänsterna, så en labbfil kan inte smyga in egna rader.
//!
//! Databasnamn, användarnamn och nät kontrolleras innan de skrivs. Ett lösenord
//! skrivs som en SQL-sträng med `'` fördubblat i `init.sql`.

use crate::model::{Node, Service, ServiceEngine, ServiceKind};
use std::net::IpAddr;

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-postgres";
/// `$0` i skriptet som startar servern.
pub const START_NAME: &str = "natlabb-postgres-start";
/// `$0` i skriptet som stoppar servern.
pub const STOP_NAME: &str = "natlabb-postgres-stop";

/// Databasens namn när fältet är tomt.
pub const DEFAULT_DATABASE: &str = "natlabb";
/// Användarens namn när fältet är tomt.
pub const DEFAULT_USER: &str = "natlabb";
/// Lösenordet när fältet är tomt.
pub const DEFAULT_PASSWORD: &str = "natlabb";
/// Standardporten för PostgreSQL (`ServiceKind::Database::port`).
pub const DEFAULT_PORT: u16 = 5432;
/// Den största SQL-texten som skrivs. Base64-kodningen måste rymmas i ett
/// argument, som `allow` bara tillåter 4096 tecken i.
pub const MAX_SQL: usize = 3000;

/// Mappen där PostgreSQL:s programversioner ligger.
pub const VERSION_DIR: &str = "/usr/lib/postgresql";

/// Är `d` en programkatalog (`/usr/lib/postgresql/<version>/bin`)?
pub fn bin_dir_ok(d: &str) -> bool {
    let Some(rest) = d.strip_prefix(VERSION_DIR) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('/') else {
        return false;
    };
    let Some(v) = rest.strip_suffix("/bin") else {
        return false;
    };
    !v.is_empty() && v.len() <= 4 && v.chars().all(|c| c.is_ascii_digit())
}

/// Den nyaste installerade versionens programkatalog (`.../16/bin`), om någon.
pub fn bin_dir() -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for e in std::fs::read_dir(VERSION_DIR).ok()? {
        let Ok(e) = e else { continue };
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(v) = name.parse::<u32>() else { continue };
        let bin = e.path().join("bin");
        if bin.join("postgres").is_file()
            && bin.join("initdb").is_file()
            && best.as_ref().is_none_or(|(b, _)| v > *b)
        {
            best = Some((v, bin.to_string_lossy().into_owned()));
        }
    }
    best.map(|(_, b)| b)
}

/// Finns PostgreSQL (en version med `initdb` och `postgres`)?
pub fn installed() -> bool {
    bin_dir().is_some()
}

/// Ett databas- eller användarnamn: `[a-z_][a-z0-9_]{0,62}`, men inte
/// `postgres`. PostgreSQL skriver gemener utan citattecken, så ett namn med
/// versaler skulle inte matcha användaren som skapas. `postgres` är
/// superanvändaren, som bara får användas över den lokala socketen.
pub fn name_ok(s: &str) -> bool {
    let mut c = s.chars();
    let Some(f) = c.next() else {
        return false;
    };
    s != "postgres"
        && (f.is_ascii_lowercase() || f == '_')
        && s.len() <= 63
        && c.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Ett lösenord: 1 till 128 tecken utan styrtecken. `'` tillåts och
/// fördubblas i SQL-strängen.
pub fn password_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control())
}

/// En nätadress med prefix, t.ex. `10.0.0.0/24`.
fn cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (a, p) = s.trim().split_once('/')?;
    let a: IpAddr = a.trim().parse().ok()?;
    let p: u8 = p.trim().parse().ok()?;
    let max = if a.is_ipv4() { 32 } else { 128 };
    (p <= max).then_some((a, p))
}

/// Nätet som en kanonisk sträng, om det är välformat (`10.0.0.0/24`).
pub fn network_ok(s: &str) -> Option<String> {
    network(s)
}

/// Nätet som en kanonisk sträng (hostbitarna nollställda), t.ex. `10.0.0.0/24`.
fn network(s: &str) -> Option<String> {
    let (a, p) = cidr(s)?;
    Some(match a {
        IpAddr::V4(a) => {
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
            format!("{}/{}", std::net::Ipv4Addr::from(u32::from(a) & mask), p)
        }
        IpAddr::V6(a) => {
            let mask = if p == 0 { 0 } else { u128::MAX << (128 - p as u32) };
            format!("{}/{}", std::net::Ipv6Addr::from(u128::from(a) & mask), p)
        }
    })
}

/// Databasnamnet som skrivs, eller standardnamnet.
pub fn database(s: &Service) -> String {
    let n = s.database.trim();
    if name_ok(n) {
        n.to_string()
    } else {
        DEFAULT_DATABASE.to_string()
    }
}

/// Användarnamnet som skrivs, eller standardnamnet.
pub fn user(s: &Service) -> String {
    let n = s.db_user.trim();
    if name_ok(n) {
        n.to_string()
    } else {
        DEFAULT_USER.to_string()
    }
}

/// Lösenordet som skrivs (för SQL-strängen), eller standardlösenordet.
pub fn password(s: &Service) -> String {
    if password_ok(&s.db_password) {
        s.db_password.clone()
    } else {
        DEFAULT_PASSWORD.to_string()
    }
}

/// De välformade näten som får ansluta, utan dubbletter.
pub fn networks(s: &Service) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in &s.allowed_networks {
        if let Some(n) = network(n)
            && !out.contains(&n)
        {
            out.push(n);
        }
    }
    out
}

/// SQL-texten som skrivs, eller en kommentar när den är tom. Texten klipps
/// till `MAX_SQL` så att den alltid ryms i ett argument.
pub fn sql(s: &Service) -> String {
    if s.sql.trim().is_empty() {
        return "-- Nätlabb: ingen SQL angiven.\n".to_string();
    }
    let mut out = String::new();
    for c in s.sql.chars() {
        if out.len() + c.len_utf8() > MAX_SQL {
            break;
        }
        out.push(c);
    }
    out
}

/// `postgresql.conf` för tjänst `index` på `n`. Servern lyssnar på alla
/// adresser i nodens namnrymd (`*`), alltså nodens egna adresser och `lo`.
/// Den rör aldrig datorns egna adresser, eftersom tjänsten bara körs i en
/// namnrymd som Nätlabb själv skapar.
pub fn config(n: &Node, index: usize) -> String {
    let p = crate::services::paths(&n.name, index);
    let port = crate::services::port(&n.ns.services[index]);
    format!(
        "# Nätlabb: databasserver (PostgreSQL) på {node}.\n\
         listen_addresses = '*'\n\
         port = {port}\n\
         unix_socket_directories = '{dir}'\n\
         unix_socket_permissions = 0700\n\
         hba_file = '{dir}/pg_hba.conf'\n\
         max_connections = 20\n\
         shared_buffers = 16MB\n\
         fsync = off\n\
         synchronous_commit = off\n\
         logging_collector = off\n\
         log_destination = 'stderr'\n\
         log_line_prefix = '%m [%p] '\n",
        node = n.name,
        dir = p.dir
    )
}

/// `pg_hba.conf`: bara den lokala socketen och `localhost` får använda
/// superanvändaren utan lösenord (så att `init.sql` kan köras). Övriga nät
/// måste ange användarens lösenord.
pub fn hba(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let db = database(s);
    let user = user(s);
    let mut out = String::from(
        "# Nätlabb: vilka som får ansluta till databasservern.\n\
         # Den lokala socketen och localhost används bara av skriptet.\n\
         local   all   all                 trust\n\
         host    all   all   127.0.0.1/32  trust\n\
         host    all   all   ::1/128       trust\n",
    );
    for net in networks(s) {
        out.push_str(&format!("host    {db} {user} {net} scram-sha-256\n"));
    }
    out
}

/// `init.sql`: skapar användaren och databasen om de saknas och sätter
/// lösenordet varje gång, så att ett ändrat lösenord gäller efter en omstart.
/// Lösenordet står i en vanlig SQL-sträng. I ett `DO $$`-block skulle `$$` i
/// lösenordet avsluta blocket, och resten av det tolkas som kommandon.
pub fn init_sql(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let db = database(s);
    let user = user(s);
    let pass = password(s).replace('\'', "''");
    format!(
        "SET standard_conforming_strings = on;\n\
         SELECT 'CREATE ROLE {user}' WHERE NOT EXISTS \
         (SELECT FROM pg_roles WHERE rolname = '{user}')\\gexec\n\
         ALTER ROLE {user} LOGIN PASSWORD '{pass}';\n\
         SELECT 'CREATE DATABASE {db} OWNER {user}' WHERE NOT EXISTS \
         (SELECT FROM pg_database WHERE datname = '{db}')\\gexec\n"
    )
}

/// Filerna skriptet skriver.
pub fn files(n: &Node, index: usize) -> Vec<(String, String)> {
    vec![
        ("service.conf".to_string(), config(n, index)),
        ("pg_hba.conf".to_string(), hba(n, index)),
        ("init.sql".to_string(), init_sql(n, index)),
        ("start.sql".to_string(), sql(&n.ns.services[index])),
    ]
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    matches!(name, "service.conf" | "pg_hba.conf" | "init.sql" | "start.sql")
}

/// Det fasta skalskriptet. Det tar tjänstekatalogen och programkatalogen,
/// skriver filerna som base64-kodade par och skapar databasklustern med
/// `initdb` som användaren `postgres`.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en databasservers filer och skapar datakatalogen.
set -e
d="$1"
b="$2"
shift 2
mkdir -p "$d"
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/$1"
    shift 2
done
: > "$d/error.log"
chown -R postgres:postgres "$d"
chmod 700 "$d"
if [ ! -f "$d/data/PG_VERSION" ]; then
    /usr/bin/setpriv --reuid=postgres --regid=postgres --init-groups -- \
        "$b/initdb" -D "$d/data" -A trust >>"$d/error.log" 2>&1
fi
"#
}

/// Det fasta skriptet som startar servern. Det startar `postgres` i
/// bakgrunden som användaren `postgres`, skriver pid-filen och kör sedan
/// `init.sql` och användarens `start.sql`. Den senare ges med `-c`, inte `-f`:
/// då går texten till servern som den är, och psql:s egna kommandon (`\\!`,
/// `\\o`, `\\copy`), som kan köra program på datorn, tolkas inte. Raden före
/// texten behövs, eftersom ett `-c` som börjar med `\\` är ett psql-kommando.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en databasserver i tjänstekatalogen.
set -e
d="$1"
b="$2"
port="$3"
user="$4"
db="$5"
rm -f "$d/service.pid"
/usr/bin/setpriv --reuid=postgres --regid=postgres --init-groups -- \
    "$b/postgres" -D "$d/data" -c config_file="$d/service.conf" >>"$d/error.log" 2>&1 &
echo $! > "$d/service.pid"
i=0
while ! "$b/pg_isready" -q -U postgres -h "$d" -p "$port"; do
    i=$((i + 1))
    if [ "$i" -ge 150 ]; then
        echo "Nätlabb: PostgreSQL startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
/usr/bin/setpriv --reuid=postgres --regid=postgres --init-groups -- \
    "$b/psql" -q -v ON_ERROR_STOP=1 -h "$d" -p "$port" -U postgres \
    -d postgres -f "$d/init.sql" >>"$d/error.log" 2>&1
if [ -s "$d/start.sql" ]; then
    /usr/bin/setpriv --reuid=postgres --regid=postgres --init-groups -- \
        "$b/psql" -q -v ON_ERROR_STOP=1 -h "$d" -p "$port" -U "$user" \
        -d "$db" -c "-- Nätlabb: SQL vid start
$(cat "$d/start.sql")" </dev/null >>"$d/error.log" 2>&1
fi
"#
}

/// Det fasta skriptet som stoppar servern. `SIGINT` ger en snabb avstängning
/// (PostgreSQL:s `SIGTERM` väntar på anslutna klienter).
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar databasservern och väntar tills processen har gått.
# När processen startade. Tomt när den är borta. Pid-filen går inte att lita på:
# många program tar bort den strax innan de avslutas, medan porten är upptagen.
born() { sed -n 's/.*) \([^ZX]\) /\1 /p' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }
f="$1"
[ -f "$f" ] || exit 0
p=$(head -n 1 "$f" | tr -dc 0-9)
b=$(born "$p")
[ -n "$b" ] && kill -INT "$p" 2>/dev/null || true
i=0
while [ -n "$b" ] && [ "$(born "$p")" = "$b" ]; do
    i=$((i + 1))
    if [ "$i" -ge 200 ]; then
        break
    fi
    sleep 0.05
done
exit 0
"#
}

/// argv (utan `ip netns exec`) som skriver filerna och skapar dataklustern.
/// Tom när PostgreSQL inte är installerat.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let Some(b) = bin_dir() else {
        return Vec::new();
    };
    let p = crate::services::paths(&n.name, index);
    let mut v: Vec<String> = vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        p.dir.clone(),
        b,
    ];
    for (name, content) in files(n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// argv (utan `ip netns exec`) som startar servern. Porten och namnen är
/// redan kontrollerade. Tom när PostgreSQL inte är installerat.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let Some(b) = bin_dir() else {
        return Vec::new();
    };
    let s = &n.ns.services[index];
    let p = crate::services::paths(&n.name, index);
    vec![
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        p.dir,
        b,
        crate::services::port(s).to_string(),
        user(s),
        database(s),
    ]
}

/// argv som stoppar servern och väntar tills processen har gått.
pub fn stop_argv(node: &str, s: &Service, index: usize) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        stop_script().to_string(),
        STOP_NAME.to_string(),
        crate::services::paths_of(node, s, index).pid,
    ]
    .to_vec()
}

/// Är `s` en databasserver som ska starta med PostgreSQL?
pub fn is_database(s: &Service) -> bool {
    s.kind == ServiceKind::Database && s.engine == ServiceEngine::Postgres
}

/// Problem i databasens namn, användare, lösenord, nät och SQL. `validate`
/// visar dem som varningar: det som inte är välformat lämnas bort.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    if !s.database.trim().is_empty() && !name_ok(s.database.trim()) {
        out.push(format!(
            "Databasnamnet \"{}\" är inte giltigt (bara gemener, siffror och _, högst 63 tecken), \
             så standardnamnet {DEFAULT_DATABASE} används.",
            s.database
        ));
    }
    if !s.db_user.trim().is_empty() && !name_ok(s.db_user.trim()) {
        out.push(format!(
            "Databasanvändaren \"{}\" är inte giltigt (bara gemener, siffror och _, högst 63 tecken), \
             så standardanvändaren {DEFAULT_USER} används.",
            s.db_user
        ));
    }
    if !s.db_password.is_empty() && !password_ok(&s.db_password) {
        out.push(
            "Lösenordet är tomt eller innehåller styrtecken, så standardlösenordet används.".to_string(),
        );
    }
    for n in &s.allowed_networks {
        if !n.trim().is_empty() && network(n).is_none() {
            out.push(format!(
                "\"{n}\" är inte ett giltigt nät (t.ex. 10.0.0.0/24), så ingen får ansluta från det."
            ));
        }
    }
    if s.sql.len() > MAX_SQL {
        out.push(format!(
            "SQL-texten är längre än {MAX_SQL} tecken, så bara början körs."
        ));
    }
    if s.sql.lines().any(|l| l.trim_start().starts_with('\\')) {
        out.push(
            "SQL-texten har rader som börjar med \\. psql:s egna kommandon körs inte, bara SQL.".to_string(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Topology};

    fn node() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "db1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Database,
            engine: ServiceEngine::Postgres,
            database: "skolan".into(),
            db_user: "lisa".into(),
            db_password: "hemlig".into(),
            allowed_networks: vec!["10.80.1.0/24".into()],
            sql: "CREATE TABLE IF NOT EXISTS t (id int);".into(),
            ..Service::default()
        }];
        n
    }

    #[test]
    fn namn_losenord_och_nat_kontrolleras() {
        assert!(name_ok("lisa") && name_ok("_x1") && name_ok("a"));
        assert!(!name_ok("") && !name_ok("Lisa") && !name_ok("1a"));
        assert!(!name_ok("a-b") && !name_ok("a b") && !name_ok("a;drop"));
        assert!(!name_ok("postgres"));
        assert!(!name_ok(&"a".repeat(64)));
        assert!(password_ok("hemlig") && password_ok("a'b\"c") && password_ok("å ä ö"));
        assert!(!password_ok("") && !password_ok("a\nb") && !password_ok(&"a".repeat(129)));
        assert_eq!(network("10.80.1.7/24").as_deref(), Some("10.80.1.0/24"));
        assert_eq!(network("fd00::12/64").as_deref(), Some("fd00::/64"));
        assert!(network("10.80.1.1/33").is_none());
        assert!(network("inte-ett-nat").is_none());
    }

    #[test]
    fn standardvarden_nar_falten_ar_tomma() {
        let s = Service {
            kind: ServiceKind::Database,
            engine: ServiceEngine::Postgres,
            ..Service::default()
        };
        assert_eq!(database(&s), "natlabb");
        assert_eq!(user(&s), "natlabb");
        assert_eq!(password(&s), "natlabb");
        assert!(networks(&s).is_empty());
        assert!(sql(&s).starts_with("-- Nätlabb"));
    }

    #[test]
    fn konfigurationen_och_vilka_som_far_ansluta() {
        let n = node();
        let p = crate::services::paths("db1", 0);
        let c = config(&n, 0);
        assert!(c.contains("listen_addresses = '*'"));
        assert!(c.contains("port = 5432"));
        assert!(c.contains(&format!("unix_socket_directories = '{}'", p.dir)));
        assert!(c.contains(&format!("hba_file = '{}/pg_hba.conf'", p.dir)));
        assert!(c.contains("unix_socket_permissions = 0700"));
        let h = hba(&n, 0);
        assert!(h.contains("local   all   all                 trust"));
        assert!(h.contains("host    skolan lisa 10.80.1.0/24 scram-sha-256"));
        // Ett annat nät än det angivna får inte ansluta.
        assert!(!h.contains("0.0.0.0/0"));
        let i = init_sql(&n, 0);
        assert!(i.contains("ALTER ROLE lisa LOGIN PASSWORD 'hemlig';") && !i.contains("$$"));
        assert!(i.contains("CREATE DATABASE skolan OWNER lisa"));
        // Ett citattecken i lösenordet fördubblas.
        let mut n2 = n.clone();
        n2.ns.services[0].db_password = "a'b".into();
        assert!(init_sql(&n2, 0).contains("PASSWORD 'a''b'"));
    }

    #[test]
    fn skripten_ar_fasta_och_tar_egna_argument() {
        assert!(setup_script().starts_with("#!/bin/sh"));
        assert!(setup_script().contains("setpriv --reuid=postgres"));
        assert!(setup_script().contains("-A trust"));
        assert!(start_script().contains("echo $! > \"$d/service.pid\""));
        assert!(start_script().contains("pg_isready"));
        assert!(start_script().contains("-f \"$d/init.sql\""));
        // Användarens SQL får aldrig tolkas av psql.
        assert!(!start_script().contains("-f \"$d/start.sql\""));
        assert!(start_script().contains("$(cat \"$d/start.sql\")"));
        assert!(stop_script().contains("kill -INT"));
        let n = node();
        let a = setup_argv(&n, 0);
        // Utan PostgreSQL blir det inget kommando (validate varnar).
        if bin_dir().is_none() {
            assert!(a.is_empty());
            assert!(start_argv(&n, 0).is_empty());
            return;
        }
        assert_eq!(&a[..4], ["sh", "-c", setup_script(), SETUP_NAME]);
        assert_eq!(a[4], "/run/natlabb/svc/db1/s0");
        assert!(bin_dir_ok(&a[5]));
        // Filerna kommer som par av namn och base64-kodat innehåll.
        let files = files(&n, 0);
        assert_eq!((a.len() - 6) / 2, files.len());
        for pair in a[6..].chunks(2) {
            assert!(file_ok(&pair[0]));
            assert!(
                pair[1]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            );
        }
        let s = start_argv(&n, 0);
        assert_eq!(&s[..4], ["sh", "-c", start_script(), START_NAME]);
        assert_eq!(s[4], "/run/natlabb/svc/db1/s0");
        assert_eq!(&s[6..], ["5432", "lisa", "skolan"]);
        let st = stop_argv("db1", &n.ns.services[0], 0);
        assert_eq!(&st[..4], ["sh", "-c", stop_script(), STOP_NAME]);
        assert_eq!(st[4], "/run/natlabb/svc/db1/s0/service.pid");
    }

    #[test]
    fn problemen_lämnas_bort() {
        let n = node();
        let mut s = n.ns.services[0].clone();
        assert!(problems(&s).is_empty());
        s.database = "Skolan".into();
        s.db_user = "1lisa".into();
        s.db_password = "a\nb".into();
        s.allowed_networks = vec!["ont-nat".into(), "10.80.2.0/24".into()];
        s.sql = "x".repeat(MAX_SQL + 1);
        let p = problems(&s);
        assert_eq!(p.len(), 5, "{p:?}");
        assert!(p[0].contains("Databasnamnet"));
        assert!(p[1].contains("Databasanvändaren"));
        assert!(p[2].contains("Lösenordet"));
        assert!(p[3].contains("giltigt nät"));
        assert!(p[4].contains("SQL-texten"));
        assert_eq!(networks(&s), vec!["10.80.2.0/24".to_string()]);
    }

    #[test]
    fn bara_katalogen_for_en_version_tillats() {
        assert!(bin_dir_ok("/usr/lib/postgresql/16/bin"));
        assert!(!bin_dir_ok("/usr/lib/postgresql/16"));
        assert!(!bin_dir_ok("/usr/lib/postgresql/16/bin/"));
        assert!(!bin_dir_ok("/usr/lib/postgresql/../bin"));
        assert!(!bin_dir_ok("/usr/lib/postgresql/16/bin/.."));
        assert!(!bin_dir_ok("/tmp/postgresql/16/bin"));
        for name in ["service.conf", "pg_hba.conf", "init.sql", "start.sql"] {
            assert!(file_ok(name));
        }
        assert!(!file_ok("postgresql.conf"));
        assert!(!file_ok("data/PG_VERSION"));
        assert!(!file_ok("../service.conf"));
    }

    #[test]
    fn bara_databasservern_anvander_modulen() {
        let n = node();
        assert!(is_database(&n.ns.services[0]));
        let mut s = n.ns.services[0].clone();
        s.engine = ServiceEngine::Nginx;
        assert!(!is_database(&s));
        s.engine = ServiceEngine::Postgres;
        s.kind = ServiceKind::Web;
        assert!(!is_database(&s));
    }
}
