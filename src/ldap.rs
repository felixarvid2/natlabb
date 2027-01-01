//! Katalogtjänst i labben: OpenLDAP (`slapd`).
//!
//! En katalogserver är en vanlig L3-nod med en tjänst av slaget `Ldap`
//! (`ns.services`). Nätlabb skriver en egen `slapd.conf` och en LDIF-fil med
//! användarna och grupperna, laddar den med `slapadd` och startar `slapd` i
//! nodens namnrymd:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     data/          visas för slapd som /var/lib/ldap
//!         slapd.conf   konfigurationen
//!         ldif.<n>     bas, användare och grupper (i delar)
//!         db/          databasen, byggs om vid varje start
//!         slapd.log    bindningar och sökningar
//!     service.pid    slapds pid
//!     error.log      utskrifter från startskriptet
//! ```
//!
//! # AppArmor
//!
//! Ubuntus profil för `/usr/sbin/slapd` tillåter bara slapds egna mappar.
//! Startskriptet kör därför slapd i en egen mountnamnrymd (`unshare -m`) där
//! tjänstens `data/` ligger över `/var/lib/ldap`, så att profilen gäller och
//! släpper igenom filerna. Datorns egen katalog rörs inte.
//!
//! # Trädet
//!
//! ```text
//! <bas-DN>
//!     ou=users    uid=<namn>,ou=users,<bas-DN>   (inetOrgPerson)
//!     ou=groups   cn=<grupp>,ou=groups,<bas-DN>  (groupOfNames)
//! ```
//!
//! Lösenorden skrivs som `{SSHA}`. Bara den som loggat in får söka, och ett
//! lösenord kan aldrig läsas, bara användas för att logga in.

use crate::mail::{account_ok, accounts, ssha};
use crate::model::{Node, Service, ServiceKind};

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-ldap";
/// `$0` i startskriptet, så att `allow` känner igen det.
pub const START_NAME: &str = "natlabb-ldap-start";
/// Bas-DN när fältet är tomt.
pub const DEFAULT_BASE_DN: &str = "dc=natlabb,dc=lab";
/// Det största antalet grupper.
pub const MAX_GROUPS: usize = 10;
/// Hur mycket LDIF-text som skrivs i varje argument.
const CHUNK: usize = 2500;

/// Finns `slapd` och `slapadd`?
pub fn installed() -> bool {
    ["/usr/sbin/slapd", "/usr/sbin/slapadd"]
        .iter()
        .all(|p| std::path::Path::new(p).is_file())
}

/// Är `s` en katalogserver?
pub fn is_ldap(s: &Service) -> bool {
    s.kind == ServiceKind::Ldap
}

/// Ett bas-DN av `dc=`-led, t.ex. `dc=skolan,dc=lab`.
pub fn base_dn_ok(s: &str) -> bool {
    s.len() <= 128
        && s.split(',').all(|p| {
            p.strip_prefix("dc=").is_some_and(|v| {
                !v.is_empty()
                    && v.len() <= 63
                    && !v.starts_with('-')
                    && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            })
        })
}

/// Bas-DN som används.
pub fn base_dn(s: &Service) -> String {
    let d = s.base_dn.trim();
    if base_dn_ok(d) {
        d.to_string()
    } else {
        DEFAULT_BASE_DN.to_string()
    }
}

/// `slapd.conf`.
fn slapd_conf(s: &Service) -> String {
    let base = base_dn(s);
    format!(
        "# Nätlabb: katalogserver (OpenLDAP).\n\
         include /etc/ldap/schema/core.schema\n\
         include /etc/ldap/schema/cosine.schema\n\
         include /etc/ldap/schema/inetorgperson.schema\n\
         modulepath /usr/lib/ldap\n\
         moduleload back_mdb\n\
         pidfile /var/lib/ldap/slapd.pid\n\
         argsfile /var/lib/ldap/slapd.args\n\
         database mdb\n\
         maxsize 33554432\n\
         suffix \"{base}\"\n\
         rootdn \"cn=admin,{base}\"\n\
         directory /var/lib/ldap/db\n\
         access to attrs=userPassword\n\
         \x20   by anonymous auth\n\
         \x20   by * none\n\
         access to *\n\
         \x20   by users read\n\
         \x20   by * none\n"
    )
}

/// En LDIF-rad. Värden med annat än vanliga ASCII-tecken base64-kodas.
fn line(attr: &str, value: &str) -> String {
    let safe = value.chars().all(|c| (' '..='~').contains(&c))
        && !value.starts_with([' ', ':', '<'])
        && !value.ends_with(' ');
    if safe {
        format!("{attr}: {value}\n")
    } else {
        format!("{attr}:: {}\n", crate::services::base64(value))
    }
}

/// Grupperna som skrivs: giltigt namn, utan dubbletter, med minst en medlem
/// som finns bland användarna (`groupOfNames` kräver en medlem).
fn groups(s: &Service) -> Vec<(&str, Vec<&str>)> {
    let users = accounts(s);
    let mut out: Vec<(&str, Vec<&str>)> = Vec::new();
    for g in &s.groups {
        let name = g.name.trim();
        if !account_ok(name) || out.iter().any(|x| x.0 == name) || out.len() >= MAX_GROUPS {
            continue;
        }
        let mut members: Vec<&str> = Vec::new();
        for m in &g.members {
            let m = m.trim();
            if users.iter().any(|u| u.0 == m) && !members.contains(&m) {
                members.push(m);
            }
        }
        if !members.is_empty() {
            out.push((name, members));
        }
    }
    out
}

/// LDIF för hela trädet.
pub fn ldif(s: &Service) -> String {
    let base = base_dn(s);
    let dc = base
        .split(',')
        .next()
        .and_then(|p| p.strip_prefix("dc="))
        .unwrap_or("natlabb");
    let mut out =
        format!("dn: {base}\nobjectClass: dcObject\nobjectClass: organization\no: {dc}\ndc: {dc}\n\n");
    for ou in ["users", "groups"] {
        out.push_str(&format!(
            "dn: ou={ou},{base}\nobjectClass: organizationalUnit\nou: {ou}\n\n"
        ));
    }
    for (name, full, password) in accounts(s) {
        let cn = if full.is_empty() || full.chars().any(char::is_control) {
            name
        } else {
            full
        };
        let sn = cn.split_whitespace().last().unwrap_or(name);
        out.push_str(&format!(
            "dn: uid={name},ou=users,{base}\nobjectClass: inetOrgPerson\nuid: {name}\n{}{}userPassword: {}\n\n",
            line("cn", cn),
            line("sn", sn),
            ssha(password)
        ));
    }
    for (name, members) in groups(s) {
        out.push_str(&format!(
            "dn: cn={name},ou=groups,{base}\nobjectClass: groupOfNames\ncn: {name}\n"
        ));
        for m in members {
            out.push_str(&format!("member: uid={m},ou=users,{base}\n"));
        }
        out.push('\n');
    }
    out
}

/// Filerna i tjänstekatalogens `data/`. LDIF-texten delas så att varje del
/// ryms i ett argument; startskriptet sätter ihop delarna.
pub fn files(n: &Node, index: usize) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    let mut out = vec![("slapd.conf".to_string(), slapd_conf(s))];
    let text = ldif(s);
    let mut part = String::new();
    let mut i = 0;
    for c in text.chars() {
        part.push(c);
        if part.len() >= CHUNK {
            out.push((format!("ldif.{i:02}"), std::mem::take(&mut part)));
            i += 1;
        }
    }
    if !part.is_empty() {
        out.push((format!("ldif.{i:02}"), part));
    }
    out
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    name == "slapd.conf"
        || name
            .strip_prefix("ldif.")
            .is_some_and(|n| n.len() == 2 && n.chars().all(|c| c.is_ascii_digit()))
}

/// Det fasta skriptet: skriver filerna (base64-kodade par) i `data/`.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en katalogservers filer.
set -e
d="$1"
shift
mkdir -p "$d/data"
rm -f "$d/data"/ldif.*
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/data/$1"
    shift 2
done
chmod 700 "$d/data"
: > "$d/error.log"
"#
}

/// argv (utan `ip netns exec`) som skriver filerna.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let mut v: Vec<String> = [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
    ]
    .to_vec();
    for (name, content) in files(n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// Startskriptet: bygger databasen med `slapadd` och kör `slapd` i en egen
/// mountnamnrymd, och väntar tills porten lyssnar.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en katalogserver (slapd) i tjänstekatalogen.
set -e
d="$1"
port="$2"
if [ ! -d /var/lib/ldap ]; then
    echo "Nätlabb: /var/lib/ldap saknas (installera slapd)" >>"$d/error.log"
    exit 1
fi
rm -f "$d/service.pid"
unshare -m --propagation private sh -c '
set -e
mount --bind "$1/data" /var/lib/ldap
cd /var/lib/ldap
rm -rf db
mkdir db
cat ldif.* > all.ldif
/usr/sbin/slapadd -q -f /var/lib/ldap/slapd.conf -l /var/lib/ldap/all.ldif
rm -f all.ldif
chown -R openldap:openldap /var/lib/ldap
echo $$ > "$1/service.pid"
exec /usr/sbin/slapd -f /var/lib/ldap/slapd.conf -h "ldap://0.0.0.0:$2/" -u openldap -g openldap -d 256 >>/var/lib/ldap/slapd.log 2>&1
' natlabb-ldap-ns "$d" "$port" </dev/null >>"$d/error.log" 2>&1 &
i=0
while ! ss -ltnH "sport = :$port" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 300 ]; then
        echo "Nätlabb: slapd startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som startar katalogservern.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
        crate::services::port(&n.ns.services[index]).to_string(),
    ]
    .to_vec()
}

/// Loggfilerna som liveinfon visar.
pub fn log_paths(dir: &str) -> Vec<(&'static str, String)> {
    vec![
        ("slapd.log", format!("{dir}/data/slapd.log")),
        ("error.log", format!("{dir}/error.log")),
    ]
}

/// Problem med bas-DN, användare och grupper, för `validate`.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let d = s.base_dn.trim();
    if !d.is_empty() && !base_dn_ok(d) {
        out.push(format!(
            "Bas-DN \"{d}\" är inte giltigt (t.ex. dc=skolan,dc=lab), så {DEFAULT_BASE_DN} används."
        ));
    }
    out.extend(crate::mail::account_problems(s, "användare"));
    let users = accounts(s);
    for g in &s.groups {
        let name = g.name.trim();
        if !account_ok(name) {
            out.push(format!(
                "\"{name}\" är inget giltigt gruppnamn (gemener, siffror och . _ -), så gruppen \
                 hoppas över."
            ));
            continue;
        }
        for m in &g.members {
            if !users.iter().any(|u| u.0 == m.trim()) {
                out.push(format!(
                    "Gruppen \"{name}\" har medlemmen \"{}\", som inte är en användare.",
                    m.trim()
                ));
            }
        }
        if !g.members.iter().any(|m| users.iter().any(|u| u.0 == m.trim())) {
            out.push(format!(
                "Gruppen \"{name}\" har ingen medlem, så den skapas inte."
            ));
        }
    }
    if s.groups.len() > MAX_GROUPS {
        out.push(format!("Högst {MAX_GROUPS} grupper används; resten hoppas över."));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Account, LdapGroup, NodeKind, ServiceEngine, Topology};

    fn service() -> Service {
        Service {
            kind: ServiceKind::Ldap,
            engine: ServiceEngine::Slapd,
            base_dn: "dc=skolan,dc=lab".into(),
            accounts: (0..20)
                .map(|i| Account {
                    level: None,
                    name: format!("u{i}"),
                    full_name: format!("Åsa Öberg {i}"),
                    password: "hemligt ord".into(),
                    vlan: None,
                })
                .collect(),
            groups: vec![
                LdapGroup {
                    name: "larare".into(),
                    members: vec!["u1".into(), "finns-inte".into()],
                },
                LdapGroup {
                    name: "tom".into(),
                    members: Vec::new(),
                },
            ],
            ..Service::default()
        }
    }

    #[test]
    fn bas_dn_kontrolleras() {
        assert!(base_dn_ok("dc=skolan,dc=lab"));
        for bad in ["", "dc=", "o=x", "dc=a b", "dc=a\",dc=b", "dc=a\nrootpw x"] {
            assert!(!base_dn_ok(bad), "{bad}");
        }
    }

    #[test]
    fn ldif_och_delarna() {
        let s = service();
        let l = ldif(&s);
        assert!(l.contains("dn: uid=u1,ou=users,dc=skolan,dc=lab\n"));
        assert!(l.contains(&format!("cn:: {}\n", crate::services::base64("Åsa Öberg 1"))));
        assert!(l.contains("member: uid=u1,ou=users,dc=skolan,dc=lab\n"));
        assert!(!l.contains("finns-inte") && !l.contains("cn=tom"));
        assert!(!l.contains("hemligt ord"));
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(id).unwrap().ns.services = vec![s];
        let n = t.node(id).unwrap();
        let f = files(n, 0);
        assert!(f.len() > 2, "LDIF:en ska delas");
        assert!(f.iter().all(|x| file_ok(&x.0)));
        let argv = setup_argv(n, 0);
        assert!(argv.iter().skip(4).all(|a| a.len() <= 4096));
        assert!(
            problems(&n.ns.services[0])
                .iter()
                .any(|p| p.contains("finns-inte"))
        );
    }

    #[test]
    fn losenord_kan_bara_anvandas_for_inloggning() {
        let c = slapd_conf(&service());
        assert!(c.contains("access to attrs=userPassword\n    by anonymous auth\n    by * none\n"));
        assert!(!c.contains("rootpw"));
    }
}
