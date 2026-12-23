//! E-postserver i labben: Postfix (SMTP) och Dovecot (IMAP).
//!
//! En e-postserver är en vanlig L3-nod med en tjänst av slaget `Mail`
//! (`ns.services`), som de andra tjänsterna i `crate::services`. Tjänsten
//! startar både Postfix och Dovecot inuti nodens namnrymd, med en egen domän
//! och egna brevlådor:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     postfix/      visas för Postfix som /etc/postfix
//!         main.cf, master.cf, vmailbox, transport, dnsfilter
//!     spool/        kön: pid, public och private binds in över den sparade
//!     lib/          visas som /var/lib/postfix (mail.log)
//!     dovecot/      visas som /var/lib/dovecot
//!         dovecot.conf, users, dovecot.log
//!     data          sökvägen till de sparade breven
//!     resolv.conf   visas som /etc/resolv.conf (nodens namnservrar)
//!     service.pid   pid för skriptet som håller ihop de två programmen
//!     error.log     utskrifter från startskriptet
//! ```
//!
//! Brevlådorna (med Dovecots index, så att klienter inte hämtar om allt) och
//! Postfix kö sparas utanför `/run` (se `crate::svcdata`) och finns kvar när
//! tjänsten rivs eller byggs om. De binds in på samma sökvägar som ovan.
//!
//! # Datorns egen e-post rörs inte
//!
//! Postfix vill ha sin konfiguration i `/etc/postfix`. Startskriptet kör därför
//! båda programmen i en egen mountnamnrymd (`unshare -m`), där katalogerna ovan
//! är bindningar över `/etc/postfix`, `/var/spool/postfix`, `/var/lib/postfix`,
//! `/var/lib/dovecot` och `/etc/resolv.conf`. Datorns egna filer och en körande
//! e-postserver på datorn påverkas inte.
//!
//! # Brev lämnar aldrig labbet
//!
//! - `default_transport` och `relay_transport` är `error:`: bara den egna
//!   domänen och de andra e-postservrarnas domäner i ritningen kan få brev
//!   (`transport`), och det finns ingen `relayhost`.
//! - `smtp_dns_reply_filter` (`dnsfilter`) kastar alla A-poster utom
//!   e-postservrarnas egna adresser i ritningen, så ett felaktigt DNS-svar
//!   kan inte skicka brevet någon annanstans.
//! - Klienter måste logga in (SASL mot Dovecot) för att skicka till en annan
//!   domän; utan inloggning tar servern bara emot brev till egna brevlådor.
//!
//! Lösenorden skrivs bara som saltade SHA-1-hashar (`{SSHA}`).

use std::net::Ipv4Addr;

use crate::model::{Node, Service, ServiceKind, Topology};

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-mail";
/// `$0` i startskriptet, så att `allow` känner igen det.
pub const START_NAME: &str = "natlabb-mail-start";
/// Postfix huvudprocess.
pub const MASTER: &str = "/usr/lib/postfix/sbin/master";
/// Dovecots leveransprogram, som Postfix lämnar breven till.
pub const LDA: &str = "/usr/lib/dovecot/dovecot-lda";
/// Domänen när fältet är tomt.
pub const DEFAULT_DOMAIN: &str = "natlabb.lab";
/// Lösenordet när fältet är tomt.
pub const DEFAULT_PASSWORD: &str = "natlabb";
/// Porten för SMTP. Andra e-postservrar levererar alltid hit, så den går inte
/// att ändra.
pub const SMTP_PORT: u16 = 25;
/// Porten för IMAP.
pub const IMAP_PORT: u16 = 143;
/// Det största antalet brevlådor (och användare) i en tjänst, så att filerna
/// ryms i skriptets argument.
pub const MAX_ACCOUNTS: usize = 20;

/// Finns Postfix och Dovecot (med IMAP)?
pub fn installed() -> bool {
    [MASTER, LDA, "/usr/lib/dovecot/imap"]
        .iter()
        .all(|p| std::path::Path::new(p).is_file())
        && crate::deps::find_in_path("dovecot").is_some()
}

/// Är `s` en e-postserver?
pub fn is_mail(s: &Service) -> bool {
    s.kind == ServiceKind::Mail
}

/// Ett brevlådenamn eller användarnamn: `[a-z0-9][a-z0-9._-]{0,31}` utan `..`.
pub fn account_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.contains("..")
        && !s.ends_with('.')
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// En e-postdomän: minst två led, gemener, siffror och `-`, högst 64 tecken.
pub fn domain_ok(s: &str) -> bool {
    s.len() <= 64
        && s.contains('.')
        && !s.ends_with('.')
        && !s.chars().any(|c| c.is_ascii_uppercase())
        && s.rsplit('.')
            .next()
            .is_some_and(|l| l.chars().any(|c| c.is_ascii_alphabetic()))
        && crate::dns::domain_ok(s)
}

/// Domänen som används: den egna om den är giltig, annars standarddomänen.
pub fn domain(s: &Service) -> String {
    let d = s.mail_domain.trim().to_ascii_lowercase();
    if domain_ok(&d) {
        d
    } else {
        DEFAULT_DOMAIN.to_string()
    }
}

/// De giltiga kontona, utan dubbletter och högst `MAX_ACCOUNTS`. Ger namn,
/// fullständigt namn och lösenord (standardlösenordet när det egna saknas).
pub fn accounts(s: &Service) -> Vec<(&str, &str, &str)> {
    let mut out: Vec<(&str, &str, &str)> = Vec::new();
    for a in &s.accounts {
        let name = a.name.trim();
        if !account_ok(name) || out.iter().any(|x| x.0 == name) || out.len() >= MAX_ACCOUNTS {
            continue;
        }
        let password = if crate::postgres::password_ok(&a.password) {
            a.password.as_str()
        } else {
            DEFAULT_PASSWORD
        };
        out.push((name, a.full_name.trim(), password));
    }
    out
}

/// SHA-1 (FIPS 180-4). Behövs för `{SSHA}`, som både Dovecot och slapd läser.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in m.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, x) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*x);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (s, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// `{SSHA}` med det givna saltet: base64 av SHA-1(lösenord + salt) + salt.
fn ssha_with(password: &str, salt: &[u8]) -> String {
    let mut input = password.as_bytes().to_vec();
    input.extend_from_slice(salt);
    let mut out = sha1(&input).to_vec();
    out.extend_from_slice(salt);
    format!("{{SSHA}}{}", crate::services::base64_bytes(&out))
}

/// Ett lösenord som `{SSHA}` med ett slumpmässigt salt ur `/dev/urandom`.
pub fn ssha(password: &str) -> String {
    use std::io::Read;
    let mut salt = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut salt))
        .is_err()
    {
        // Utan slumpkälla saltas med tiden; hashen är fortfarande giltig.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default();
        salt = now.to_be_bytes();
    }
    ssha_with(password, &salt)
}

/// Nodens fasta IPv4-adresser på alla kablar och VLAN-gränssnitt.
fn addresses(t: &Topology, n: &Node) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for l in t.links_of(n.id) {
        let Some((me, _)) = l.ends_for(n.id) else {
            continue;
        };
        let addrs = me
            .iface
            .addrs
            .iter()
            .chain(me.iface.vlans.iter().flat_map(|v| v.addrs.iter()));
        for a in addrs {
            if let Some(ip) = a
                .split_once('/')
                .and_then(|(ip, _)| ip.trim().parse::<Ipv4Addr>().ok())
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

/// Alla e-postservrars domäner och adresser i ritningen. Det är de enda
/// ställen brev får skickas till.
pub fn lab(t: &Topology) -> Vec<(String, Vec<Ipv4Addr>)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        for s in n.ns.services.iter().filter(|s| is_mail(s)) {
            out.push((domain(s), addresses(t, n)));
        }
    }
    out
}

/// Postfix `main.cf`.
fn main_cf(s: &Service) -> String {
    let d = domain(s);
    let denied = "error:Natlabb: brevet far inte lamna labbet";
    format!(
        "# Nätlabb: Postfix för {d}.\n\
         compatibility_level = 3.6\n\
         myhostname = mail.{d}\n\
         mydomain = {d}\n\
         myorigin = $mydomain\n\
         mydestination =\n\
         mynetworks = 127.0.0.0/8\n\
         inet_interfaces = all\n\
         inet_protocols = ipv4\n\
         relayhost =\n\
         relay_domains =\n\
         allow_percent_hack = no\n\
         virtual_mailbox_domains = {d}\n\
         virtual_mailbox_maps = texthash:/etc/postfix/vmailbox\n\
         virtual_alias_maps =\n\
         virtual_transport = dovecot\n\
         dovecot_destination_recipient_limit = 1\n\
         alias_maps =\n\
         alias_database =\n\
         local_recipient_maps =\n\
         local_transport = {denied}\n\
         default_transport = {denied}\n\
         relay_transport = {denied}\n\
         transport_maps = texthash:/etc/postfix/transport\n\
         smtp_dns_reply_filter = regexp:/etc/postfix/dnsfilter\n\
         smtp_tls_security_level = none\n\
         smtpd_tls_security_level = none\n\
         smtpd_sasl_auth_enable = yes\n\
         smtpd_sasl_type = dovecot\n\
         smtpd_sasl_path = private/auth\n\
         smtpd_sasl_security_options = noanonymous\n\
         smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination\n\
         smtpd_peername_lookup = no\n\
         biff = no\n\
         maillog_file = /var/lib/postfix/mail.log\n\
         message_size_limit = 10240000\n\
         queue_run_delay = 10s\n\
         minimal_backoff_time = 10s\n\
         maximal_backoff_time = 60s\n"
    )
}

/// Postfix `master.cf`. Ingen process körs i chroot, så att namnuppslagen
/// använder nodens `resolv.conf`.
fn master_cf() -> String {
    let mut out = String::from(
        "# Nätlabb: Postfix processer (ingen chroot).\n\
         smtp inet n - n - - smtpd\n\
         pickup unix n - n 60 1 pickup\n\
         cleanup unix n - n - 0 cleanup\n\
         qmgr unix n - n 300 1 qmgr\n\
         tlsmgr unix - - n 1000? 1 tlsmgr\n\
         rewrite unix - - n - - trivial-rewrite\n\
         bounce unix - - n - 0 bounce\n\
         defer unix - - n - 0 bounce\n\
         trace unix - - n - 0 bounce\n\
         verify unix - - n - 1 verify\n\
         flush unix n - n 1000? 0 flush\n\
         proxymap unix - - n - - proxymap\n\
         proxywrite unix - - n - 1 proxymap\n\
         smtp unix - - n - - smtp\n\
         relay unix - - n - - smtp\n\
         showq unix n - n - - showq\n\
         error unix - - n - - error\n\
         retry unix - - n - - error\n\
         discard unix - - n - - discard\n\
         anvil unix - - n - 1 anvil\n\
         scache unix - - n - 1 scache\n\
         postlog unix-dgram n - n - 1 postlogd\n\
         dovecot unix - n n - - pipe\n",
    );
    out.push_str(&format!(
        "  flags=DRhu user=mail:mail argv={LDA} -c /var/lib/dovecot/dovecot.conf -f ${{sender}} \
         -d ${{user}}@${{nexthop}}\n"
    ));
    out
}

/// De andra domänerna i labbet, som får brev via DNS (MX).
fn transport(s: &Service, lab: &[(String, Vec<Ipv4Addr>)]) -> String {
    let own = domain(s);
    let mut seen: Vec<&str> = Vec::new();
    let mut out = String::from("# Nätlabb: de andra e-postdomänerna i labbet.\n");
    for (d, _) in lab {
        if *d != own && !seen.contains(&d.as_str()) {
            seen.push(d);
            out.push_str(&format!("{d} smtp:\n"));
        }
    }
    out
}

/// Filtret för DNS-svaren: bara MX, CNAME och e-postservrarnas adresser.
fn dns_filter(lab: &[(String, Vec<Ipv4Addr>)]) -> String {
    let mut ips: Vec<String> = Vec::new();
    for ip in lab.iter().flat_map(|(_, a)| a) {
        let ip = ip.to_string().replace('.', "\\.");
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    let a = if ips.is_empty() {
        String::new()
    } else {
        format!("|A ({})$", ips.join("|"))
    };
    format!("!/ IN (MX |CNAME {a})/ IGNORE\n")
}

/// Dovecots konfiguration. Alla sökvägar ligger under `/var/lib/dovecot`, som
/// är tjänstens `dovecot/` i mountnamnrymden.
fn dovecot_conf(s: &Service) -> String {
    let d = domain(s);
    format!(
        "# Nätlabb: Dovecot för {d}.\n\
         protocols = imap\n\
         listen = *\n\
         base_dir = /var/lib/dovecot/run\n\
         state_dir = /var/lib/dovecot\n\
         log_path = /var/lib/dovecot/dovecot.log\n\
         ssl = no\n\
         disable_plaintext_auth = no\n\
         auth_mechanisms = plain login\n\
         default_internal_user = dovecot\n\
         default_login_user = dovenull\n\
         mail_uid = mail\n\
         mail_gid = mail\n\
         first_valid_uid = 1\n\
         mail_location = maildir:/var/lib/dovecot/mail/%d/%n\n\
         postmaster_address = postmaster@{d}\n\
         namespace inbox {{\n\
         \x20 inbox = yes\n\
         }}\n\
         passdb {{\n\
         \x20 driver = passwd-file\n\
         \x20 args = username_format=%u /var/lib/dovecot/users\n\
         }}\n\
         userdb {{\n\
         \x20 driver = static\n\
         \x20 args = uid=mail gid=mail home=/var/lib/dovecot/mail/%d/%n\n\
         }}\n\
         service auth {{\n\
         \x20 unix_listener /var/spool/postfix/private/auth {{\n\
         \x20   mode = 0660\n\
         \x20   user = postfix\n\
         \x20   group = postfix\n\
         \x20 }}\n\
         \x20 unix_listener auth-userdb {{\n\
         \x20   mode = 0600\n\
         \x20   user = mail\n\
         \x20 }}\n\
         }}\n\
         service imap-login {{\n\
         \x20 inet_listener imap {{\n\
         \x20   port = {IMAP_PORT}\n\
         \x20 }}\n\
         \x20 inet_listener imaps {{\n\
         \x20   port = 0\n\
         \x20 }}\n\
         }}\n\
         protocol lda {{\n\
         \x20 log_path = /var/lib/dovecot/lda.log\n\
         }}\n"
    )
}

/// Filerna i tjänstekatalogen. `lab` kommer från [`lab`].
pub fn files(n: &Node, index: usize, lab: &[(String, Vec<Ipv4Addr>)]) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    let d = domain(s);
    let mut vmailbox = String::from("# Nätlabb: brevlådorna.\n");
    let mut users = String::new();
    for (name, _, password) in accounts(s) {
        vmailbox.push_str(&format!("{name}@{d} {d}/{name}/\n"));
        users.push_str(&format!("{name}@{d}:{}\n", ssha(password)));
    }
    if users.is_empty() {
        users.push_str("# Inga brevlådor.\n");
    }
    let mut resolv = String::from("# Nätlabb: nodens namnservrar.\n");
    for a in &n.ns.nameservers {
        if let Ok(a) = a.trim().parse::<std::net::IpAddr>() {
            resolv.push_str(&format!("nameserver {a}\n"));
        }
    }
    [
        ("postfix/main.cf", main_cf(s)),
        ("postfix/master.cf", master_cf()),
        ("postfix/vmailbox", vmailbox),
        ("postfix/transport", transport(s, lab)),
        ("postfix/dnsfilter", dns_filter(lab)),
        ("dovecot/dovecot.conf", dovecot_conf(s)),
        ("dovecot/users", users),
        ("resolv.conf", resolv),
    ]
    .map(|(f, c)| (f.to_string(), c))
    .to_vec()
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    matches!(
        name,
        "postfix/main.cf"
            | "postfix/master.cf"
            | "postfix/vmailbox"
            | "postfix/transport"
            | "postfix/dnsfilter"
            | "dovecot/dovecot.conf"
            | "dovecot/users"
            | "resolv.conf"
    )
}

/// Det fasta skriptet: skriver filerna (base64-kodade par) och skapar köns
/// och brevlådornas kataloger med rätt ägare. Kön och brevlådorna ligger bland
/// de sparade breven; det som redan finns där rörs inte.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en e-postservers filer och kataloger.
set -e
d="$1"
p="$2"
name="$3"
shift 3
mkdir -p "$d/postfix" "$d/spool/pid" "$d/spool/public" "$d/spool/private" "$d/lib" "$d/dovecot/mail"
chmod 755 "$d" "$d/postfix" "$d/spool" "$d/spool/pid" "$d/dovecot"
for x in /var/lib/natlabb /var/lib/natlabb/data "${p%/*}" "$p" "$p/mail" "$p/spool"; do
    if [ -L "$x" ]; then echo "Nätlabb: $x är en symbolisk länk" >&2; exit 1; fi
done
mkdir -p -m 755 /var/lib/natlabb
mkdir -p -m 700 /var/lib/natlabb/data
(umask 077; mkdir -p "$p/mail" "$p/spool")
chmod 755 "$p/spool"
mkdir -p "$p/spool/pid" "$p/spool/public" "$p/spool/private"
printf '%s\n%s\n' "$name" "$d" > "$p/namn"
printf '%s' "$p" > "$d/data"
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/$1"
    chmod 644 "$d/$1"
    shift 2
done
: > "$d/postfix/dynamicmaps.cf"
for q in active bounce corrupt defer deferred flush hold incoming saved trace maildrop; do
    mkdir -p "$p/spool/$q"
    chown postfix:root "$p/spool/$q"
    chmod 700 "$p/spool/$q"
done
chown postfix:postdrop "$p/spool/maildrop"
chmod 730 "$p/spool/maildrop"
chown postfix:postdrop "$d/spool/public"
chmod 710 "$d/spool/public"
chown postfix:root "$d/spool/private"
chmod 700 "$d/spool/private"
chown postfix:postfix "$d/lib"
chmod 700 "$d/lib"
chown mail:mail "$p/mail"
chmod 700 "$p/mail"
chown root:dovecot "$d/dovecot/users"
chmod 640 "$d/dovecot/users"
: > "$d/dovecot/lda.log"
chown mail:mail "$d/dovecot/lda.log"
: > "$d/error.log"
"#
}

/// argv (utan `ip netns exec`) som skriver filerna. `data_lab` är labbets nyckel.
pub fn setup_argv(t: &Topology, n: &Node, index: usize, data_lab: &str) -> Vec<String> {
    let mut v: Vec<String> = [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
        crate::svcdata::dir(&n.ns.services[index], data_lab, &n.name).unwrap_or_default(),
        crate::svcdata::label(data_lab, &n.name),
    ]
    .to_vec();
    for (name, content) in files(n, index, &lab(t)) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// Startskriptet. Ett skal i en egen mountnamnrymd (pid-filen) startar Postfix
/// och Dovecot, väntar på dem och stoppar båda när det får SIGTERM.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en e-postserver (Postfix och Dovecot) i tjänstekatalogen.
set -e
d="$1"
for f in /etc/postfix /var/spool/postfix /var/lib/postfix /var/lib/dovecot /etc/resolv.conf; do
    if [ ! -e "$f" ]; then
        echo "Nätlabb: $f saknas (installera postfix och dovecot-imapd)" >>"$d/error.log"
        exit 1
    fi
done
rm -f "$d/service.pid" "$d/spool/pid/master.pid" "$d/dovecot/run/master.pid"
unshare -m --propagation private sh -c '
set -e
p=$(cat "$1/data")
mount --bind "$1/postfix" /etc/postfix
mount --bind "$p/spool" /var/spool/postfix
for s in pid public private; do mount --bind "$1/spool/$s" "/var/spool/postfix/$s"; done
mount --bind "$1/lib" /var/lib/postfix
mount --bind "$1/dovecot" /var/lib/dovecot
mount --bind "$p/mail" /var/lib/dovecot/mail
mount --bind "$1/resolv.conf" /etc/resolv.conf
echo $$ > "$1/service.pid"
/usr/lib/postfix/sbin/master -c /etc/postfix -d &
p=$!
dovecot -F -c /var/lib/dovecot/dovecot.conf &
q=$!
trap "kill $p $q 2>/dev/null || true; wait; exit 0" TERM INT
wait
' natlabb-mail-ns "$d" </dev/null >>"$d/error.log" 2>&1 &
i=0
while [ ! -s "$d/spool/pid/master.pid" ] || [ ! -s "$d/dovecot/run/master.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 300 ]; then
        echo "Nätlabb: Postfix eller Dovecot startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som startar e-postservern.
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
        ("mail.log", format!("{dir}/lib/mail.log")),
        ("dovecot.log", format!("{dir}/dovecot/dovecot.log")),
        ("error.log", format!("{dir}/error.log")),
    ]
}

/// Problem med domänen och brevlådorna, för `validate`.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let d = s.mail_domain.trim();
    if !d.is_empty() && !domain_ok(&d.to_ascii_lowercase()) {
        out.push(format!(
            "E-postdomänen \"{d}\" är inte giltig (t.ex. exempel.lab), så {DEFAULT_DOMAIN} används."
        ));
    }
    out.extend(account_problems(s, "brevlåda"));
    if accounts(s).is_empty() {
        out.push("E-postservern har ingen brevlåda, så ingen kan logga in eller få brev.".into());
    }
    out
}

/// Problem med kontolistan. `what` är vad ett konto kallas.
pub fn account_problems(s: &Service, what: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for a in &s.accounts {
        let name = a.name.trim();
        if !account_ok(name) {
            out.push(format!(
                "\"{name}\" är inget giltigt namn på en {what} (gemener, siffror och . _ -, högst \
                 32 tecken), så den hoppas över."
            ));
        } else if seen.contains(&name) {
            out.push(format!(
                "Det finns två av {what}n \"{name}\"; bara den första används."
            ));
        }
        seen.push(name);
        if !a.password.is_empty() && !crate::postgres::password_ok(&a.password) {
            out.push(format!(
                "Lösenordet för \"{name}\" innehåller styrtecken eller är för långt, så \
                 standardlösenordet används."
            ));
        }
    }
    if s.accounts.len() > MAX_ACCOUNTS {
        out.push(format!(
            "Högst {MAX_ACCOUNTS} konton används; resten hoppas över."
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Account, NodeKind, ServiceEngine};

    fn account(name: &str, password: &str) -> Account {
        Account {
            name: name.into(),
            password: password.into(),
            ..Account::default()
        }
    }

    fn mail_service(domain: &str) -> Service {
        Service {
            kind: ServiceKind::Mail,
            engine: ServiceEngine::Postfix,
            mail_domain: domain.into(),
            accounts: vec![account("anna", "hemligt ord")],
            ..Service::default()
        }
    }

    #[test]
    fn sha1_och_ssha() {
        let hex: String = sha1(b"abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
        let long: String = sha1(&[b'a'; 200]).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(long, "e61cfffe0d9195a525fc6cf06ca2d77119c24a40");
        // base64(sha1("secret" + "salt") + "salt")
        assert_eq!(
            ssha_with("secret", b"salt"),
            "{SSHA}gVK8WC9YyFT1gMsQHTGCgT3sSv5zYWx0"
        );
        // Saltet är slumpmässigt.
        assert_ne!(ssha("x"), ssha("x"));
    }

    #[test]
    fn namn_och_domaner_kontrolleras() {
        assert!(account_ok("anna.svensson") && account_ok("a1_-"));
        for bad in ["", "Anna", ".a", "a..b", "a.", "a b", "a:b", "a@b", "å"] {
            assert!(!account_ok(bad), "{bad}");
        }
        assert!(domain_ok("norr.lab") && domain_ok("a.b.se"));
        for bad in ["lab", "Norr.lab", "norr.lab.", "a b.se", "10.0.0.1", "x.se\ny"] {
            assert!(!domain_ok(bad), "{bad}");
        }
    }

    #[test]
    fn filerna_haller_brevet_i_labbet() {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        t.add_link(a, b);
        t.links[0].a.iface.addrs = vec!["10.0.0.1/24".into()];
        t.links[0].b.iface.addrs = vec!["10.0.0.2/24".into()];
        t.node_mut(a).unwrap().ns.services = vec![mail_service("norr.lab")];
        t.node_mut(a).unwrap().ns.nameservers = vec!["10.0.0.53".into(), "skräp".into()];
        t.node_mut(b).unwrap().ns.services = vec![mail_service("syd.lab")];
        let f = files(t.node(a).unwrap(), 0, &lab(&t));
        let get = |name: &str| f.iter().find(|x| x.0 == name).unwrap().1.clone();
        let main = get("postfix/main.cf");
        assert!(main.contains("default_transport = error:"), "{main}");
        assert!(main.contains("relayhost =\n"));
        assert!(main.contains("mynetworks = 127.0.0.0/8\n"));
        assert!(main.contains("reject_unauth_destination"));
        assert_eq!(get("postfix/transport").lines().nth(1), Some("syd.lab smtp:"));
        assert_eq!(
            get("postfix/dnsfilter"),
            "!/ IN (MX |CNAME |A (10\\.0\\.0\\.1|10\\.0\\.0\\.2)$)/ IGNORE\n"
        );
        assert!(get("resolv.conf").ends_with("nameserver 10.0.0.53\n"));
        let users = get("dovecot/users");
        assert!(users.starts_with("anna@norr.lab:{SSHA}"), "{users}");
        // Lösenordet står aldrig i klartext i någon fil eller i argv.
        assert!(f.iter().all(|x| !x.1.contains("hemligt ord")));
        let argv = setup_argv(&t, t.node(a).unwrap(), 0, "labb");
        assert!(argv.iter().all(|x| !x.contains("hemligt")));
        assert!(f.iter().all(|x| file_ok(&x.0) && !x.1.is_empty()));
    }
}
