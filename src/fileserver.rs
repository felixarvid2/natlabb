//! Filserver i labben: Samba (`smbd`) eller NFS (`ganesha.nfsd`).
//!
//! En filserver är en vanlig L3-nod med en tjänst av slaget `Fileserver`
//! (`ns.services`). Motorn avgör protokollet: Samba delar ut katalogerna över
//! SMB (port 445) till inloggade användare, NFS-Ganesha över NFS version 4
//! (port 2049) utan inloggning. Båda körs i nodens namnrymd:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     smb.conf, passwd, group      Sambas konfiguration och konton
//!     private/smbpasswd            lösenorden som NT-hashar
//!     ganesha.conf                 NFS-serverns konfiguration
//!     shares/                      där utdelningarna binds in
//!     data                         sökvägen till utdelningarnas filer
//!     log/                         loggarna
//!     service.pid                  pid
//!     error.log                    utskrifter från startskriptet
//! ```
//!
//! # Datorns egen Samba och NFS rörs inte
//!
//! Programmet körs i en egen mountnamnrymd (`unshare -m`). För Samba ligger
//! tjänstens `passwd` och `group` över `/etc/passwd` och `/etc/group`, så att
//! labbets användare finns bara där (inga användare skapas på datorn), och
//! datorns Samba-kataloger täcks av tomma `tmpfs`. NFS-servern körs i
//! användarläge (kärnans `nfsd` går inte att hålla inne i en namnrymd) och får
//! inte nå datorns D-Bus eller `rpcbind`. Bara kataloger under tjänstens egen
//! mapp delas ut. Själva filerna sparas utanför `/run` (se `crate::svcdata`) och
//! finns kvar när tjänsten rivs eller byggs om.

use crate::model::{Node, Service, ServiceEngine, ServiceKind, Share};

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-files";
/// `$0` i Sambas startskript, så att `allow` känner igen det.
pub const SAMBA_START_NAME: &str = "natlabb-samba-start";
/// `$0` i NFS-serverns startskript, så att `allow` känner igen det.
pub const NFS_START_NAME: &str = "natlabb-nfs-start";
/// Det största antalet utdelningar.
pub const MAX_SHARES: usize = 10;
/// Första användarnumret för labbets konton.
const FIRST_UID: u32 = 20000;

/// Finns programmet för motorn?
pub fn installed(e: ServiceEngine) -> bool {
    match e {
        ServiceEngine::Samba => std::path::Path::new("/usr/sbin/smbd").is_file(),
        ServiceEngine::Ganesha => std::path::Path::new("/usr/bin/ganesha.nfsd").is_file(),
        _ => false,
    }
}

/// Är `s` en filserver?
pub fn is_files(s: &Service) -> bool {
    s.kind == ServiceKind::Fileserver
}

/// Ett utdelningsnamn: gemener, siffror, `-` och `_`, och inget av Sambas
/// egna namn.
pub fn share_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
        && !["global", "homes", "printers"].contains(&name)
}

/// Utdelningarna som används: giltigt namn, utan dubbletter, högst
/// [`MAX_SHARES`].
pub fn shares(s: &Service) -> Vec<&Share> {
    let mut out: Vec<&Share> = Vec::new();
    for sh in &s.shares {
        if share_ok(sh.name.trim())
            && out.len() < MAX_SHARES
            && !out.iter().any(|x| x.name.trim() == sh.name.trim())
        {
            out.push(sh);
        }
    }
    out
}

/// Användarna: kontona utom namnen som hör till systemet.
pub fn users(s: &Service) -> Vec<(&str, &str)> {
    crate::mail::accounts(s)
        .into_iter()
        .filter(|a| a.0 != "root" && a.0 != "nobody")
        .map(|a| (a.0, a.2))
        .collect()
}

/// MD4 (RFC 1320). NT-hashen är MD4 av lösenordet i UTF-16LE.
fn md4(data: &[u8]) -> [u8; 16] {
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64) * 8).to_le_bytes());
    for block in m.chunks(64) {
        let x: Vec<u32> = block
            .chunks(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect();
        let mut v = h;
        let rounds: [(u32, [usize; 16], [u32; 4]); 3] = [
            (
                0,
                [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
                [3, 7, 11, 19],
            ),
            (
                0x5a827999,
                [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15],
                [3, 5, 9, 13],
            ),
            (
                0x6ed9eba1,
                [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15],
                [3, 9, 11, 15],
            ),
        ];
        for (r, (k, order, shifts)) in rounds.iter().enumerate() {
            for (i, &j) in order.iter().enumerate() {
                let t = (16 - i) % 4;
                let (a, b, c, d) = (v[t], v[(t + 1) % 4], v[(t + 2) % 4], v[(t + 3) % 4]);
                let f = match r {
                    0 => (b & c) | (!b & d),
                    1 => (b & c) | (b & d) | (c & d),
                    _ => b ^ c ^ d,
                };
                v[t] = a
                    .wrapping_add(f)
                    .wrapping_add(x[j])
                    .wrapping_add(*k)
                    .rotate_left(shifts[i % 4]);
            }
        }
        for (s, v) in h.iter_mut().zip(v) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0u8; 16];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// NT-hashen för ett lösenord, som 32 versala hexsiffror.
pub fn nt_hash(password: &str) -> String {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    md4(&utf16).iter().map(|b| format!("{b:02X}")).collect()
}

/// `smb.conf` för tjänsten i katalogen `d`.
fn smb_conf(s: &Service, d: &str) -> String {
    let mut c = format!(
        "# Nätlabb: filserver (Samba).\n\
         [global]\n\
         server role = standalone server\n\
         passdb backend = smbpasswd:{d}/private/smbpasswd\n\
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
         load printers = no\n\
         printing = bsd\n\
         printcap name = /dev/null\n\
         disable spoolss = yes\n\
         map to guest = never\n\
         restrict anonymous = 2\n\
         usershare max shares = 0\n\
         multicast dns register = no\n"
    );
    let nets = crate::postgres::networks(s);
    if !nets.is_empty() {
        c.push_str(&format!(
            "hosts allow = 127.0.0.1 {}\nhosts deny = ALL\n",
            nets.join(" ")
        ));
    }
    let users = users(s);
    for sh in shares(s) {
        let name = sh.name.trim();
        let allowed: Vec<&str> = users
            .iter()
            .map(|u| u.0)
            .filter(|u| sh.users.is_empty() || sh.users.iter().any(|a| a.trim() == *u))
            .collect();
        c.push_str(&format!(
            "[{name}]\n\
             path = {d}/shares/{name}\n\
             read only = {}\n\
             guest ok = no\n\
             force user = nobody\n\
             force group = nogroup\n\
             create mask = 0660\n\
             directory mask = 0770\n",
            if sh.read_only { "yes" } else { "no" }
        ));
        // En tom lista i `valid users` betyder alla, så en utdelning utan
        // någon giltig användare stängs av i stället.
        if allowed.is_empty() {
            c.push_str("available = no\n");
        } else {
            c.push_str(&format!("valid users = {}\n", allowed.join(" ")));
        }
    }
    c
}

/// `ganesha.conf` för tjänsten i katalogen `d`. Bara NFS version 4.
fn ganesha_conf(s: &Service, d: &str) -> String {
    let nets = crate::postgres::networks(s);
    let clients = if nets.is_empty() {
        "*".to_string()
    } else {
        nets.join(", ")
    };
    let mut c = format!(
        "# Nätlabb: filserver (NFS-Ganesha).\n\
         NFS_CORE_PARAM {{\n\
         \x20   Protocols = 4;\n\
         \x20   NFS_Port = 2049;\n\
         \x20   Enable_NLM = false;\n\
         \x20   Enable_RQUOTA = false;\n\
         \x20   Enable_UDP = false;\n\
         }}\n\
         NFSV4 {{\n\
         \x20   Graceless = true;\n\
         \x20   RecoveryBackend = fs_ng;\n\
         \x20   RecoveryRoot = {d}/recovery;\n\
         }}\n\
         NFS_KRB5 {{\n\
         \x20   Active_krb5 = false;\n\
         }}\n"
    );
    for (i, sh) in shares(s).iter().enumerate() {
        let name = sh.name.trim();
        c.push_str(&format!(
            "EXPORT {{\n\
             \x20   Export_Id = {};\n\
             \x20   Path = {d}/shares/{name};\n\
             \x20   Pseudo = /{name};\n\
             \x20   Protocols = 4;\n\
             \x20   Transports = TCP;\n\
             \x20   SecType = sys;\n\
             \x20   Squash = All_Squash;\n\
             \x20   Anonymous_Uid = 65534;\n\
             \x20   Anonymous_Gid = 65534;\n\
             \x20   Access_Type = NONE;\n\
             \x20   FSAL {{ Name = VFS; }}\n\
             \x20   CLIENT {{ Clients = {clients}; Access_Type = {}; }}\n\
             }}\n",
            i + 1,
            if sh.read_only { "RO" } else { "RW" }
        ));
    }
    c
}

/// Filerna skriptet skriver. `share.<namn>` blir katalogen `shares/<namn>` bland
/// de sparade filerna, med en läsmig-fil när den är ny.
pub fn files(n: &Node, index: usize) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    let d = crate::services::paths(&n.name, index).dir;
    let mut out = Vec::new();
    if s.engine == ServiceEngine::Ganesha {
        out.push(("ganesha.conf".to_string(), ganesha_conf(s, &d)));
    } else {
        let mut passwd = String::from(
            "root:x:0:0:root:/root:/usr/sbin/nologin\n\
             nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
        );
        let mut smbpasswd = String::from("# Nätlabb: NT-hashar.\n");
        for (i, (name, password)) in users(s).iter().enumerate() {
            let uid = FIRST_UID + i as u32;
            passwd.push_str(&format!("{name}:x:{uid}:65534::/nonexistent:/usr/sbin/nologin\n"));
            smbpasswd.push_str(&format!(
                "{name}:{uid}:{}:{}:[U          ]:LCT-6000A000:\n",
                "X".repeat(32),
                nt_hash(password)
            ));
        }
        out.push(("smb.conf".to_string(), smb_conf(s, &d)));
        out.push(("passwd".to_string(), passwd));
        out.push(("group".to_string(), "root:x:0:\nnogroup:x:65534:\n".to_string()));
        out.push(("smbpasswd".to_string(), smbpasswd));
    }
    for sh in shares(s) {
        out.push((
            format!("share.{}", sh.name.trim()),
            format!("Utdelningen {} på {}.\n", sh.name.trim(), n.name),
        ));
    }
    out
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    matches!(
        name,
        "smb.conf" | "passwd" | "group" | "smbpasswd" | "ganesha.conf"
    ) || name.strip_prefix("share.").is_some_and(share_ok)
}

/// Det fasta skriptet: skriver filerna (base64-kodade par) och skapar
/// utdelningarnas kataloger bland de sparade filerna. Kataloger och filer som
/// redan finns skrivs aldrig över, och symboliska länkar följs inte.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en filservers konfiguration och utdelningar.
set -e
d="$1"
p="$2"
name="$3"
shift 3
no_link() {
    if [ -L "$1" ]; then echo "Nätlabb: $1 är en symbolisk länk" >&2; exit 1; fi
}
mkdir -p "$d/private" "$d/state" "$d/lock" "$d/cache" "$d/pid" "$d/ncalrpc" "$d/log" "$d/shares" "$d/recovery"
chmod 755 "$d" "$d/shares"
chmod 700 "$d/private"
for x in /var/lib/natlabb /var/lib/natlabb/data "${p%/*}" "$p" "$p/shares"; do
    no_link "$x"
done
mkdir -p -m 755 /var/lib/natlabb
mkdir -p -m 700 /var/lib/natlabb/data
(umask 077; mkdir -p "$p/shares")
chmod 755 "$p/shares"
printf '%s\n%s\n' "$name" "$d" > "$p/namn"
printf '%s' "$p" > "$d/data"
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
    smbpasswd)
        printf '%s' "$2" | base64 -d > "$d/private/smbpasswd"
        chmod 600 "$d/private/smbpasswd"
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
pub fn setup_argv(n: &Node, index: usize, lab: &str) -> Vec<String> {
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
    for (name, content) in files(n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// Samma som [`setup_argv`] för en filserver i domänen `dom`: bara
/// `smb.conf` och utdelningarna. Användarna kommer från domänen.
pub fn member_setup_argv(n: &Node, index: usize, lab: &str, dom: &crate::ad::Domain) -> Vec<String> {
    let s = &n.ns.services[index];
    let d = crate::services::paths(&n.name, index).dir;
    let mut v = setup_argv(n, index, lab)[..7].to_vec();
    v.push("smb.conf".to_string());
    v.push(crate::services::base64(&crate::ad::member_conf(
        s, &n.name, dom, &d,
    )));
    for sh in shares(s) {
        v.push(format!("share.{}", sh.name.trim()));
        v.push(crate::services::base64(&format!(
            "Utdelningen {} på {}.\n",
            sh.name.trim(),
            n.name
        )));
    }
    v
}

/// Sambas startskript: en egen mountnamnrymd med labbets konton, och väntan
/// tills porten lyssnar.
pub fn samba_start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en filserver (smbd) i tjänstekatalogen.
set -e
d="$1"
rm -f "$d/service.pid"
# Egen pid-namnrymd: hjälpprocesserna (samba-dcerpcd och rpcd_*) lägger sig i
# bakgrunden, och de dör bara säkert när smbd (process 1 där) avslutas.
unshare -m -p -f --propagation private sh -c '
set -e
# Processens nummer utanför namnrymden, innan /proc byts.
read -r pid rest < /proc/self/stat
mount -t proc proc /proc
mount --bind "$(cat "$1/data")/shares" "$1/shares"
mount --bind "$1/passwd" /etc/passwd
mount --bind "$1/group" /etc/group
for m in /var/lib/samba /var/cache/samba /run/samba /var/log/samba /run/dbus; do
    if [ -d "$m" ]; then mount -t tmpfs tmpfs "$m"; fi
done
echo "$pid" > "$1/service.pid"
exec /usr/sbin/smbd -F -s "$1/smb.conf" -l "$1/log"
' natlabb-samba-ns "$d" </dev/null >>"$d/error.log" 2>&1 &
i=0
while ! ss -ltnH "sport = :445" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 300 ]; then
        echo "Nätlabb: smbd startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// NFS-serverns startskript.
pub fn nfs_start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en filserver (NFS-Ganesha) i tjänstekatalogen.
set -e
d="$1"
rm -f "$d/service.pid"
unshare -m --propagation private sh -c '
set -e
mount --bind "$(cat "$1/data")/shares" "$1/shares"
for m in /run/dbus /run/ganesha /var/run/ganesha /var/lib/nfs/ganesha; do
    if [ -d "$m" ]; then mount -t tmpfs tmpfs "$m"; fi
done
if [ -e /run/rpcbind.sock ]; then mount --bind /dev/null /run/rpcbind.sock; fi
echo $$ > "$1/service.pid"
exec /usr/bin/ganesha.nfsd -F -f "$1/ganesha.conf" -L "$1/log/ganesha.log" -p "$1/ganesha.pid" -N NIV_EVENT
' natlabb-nfs-ns "$d" </dev/null >>"$d/error.log" 2>&1 &
i=0
while ! ss -ltnH "sport = :2049" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 600 ]; then
        echo "Nätlabb: ganesha.nfsd startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// Startskriptet och dess `$0` för motorn.
fn start_of(e: ServiceEngine) -> (&'static str, &'static str) {
    if e == ServiceEngine::Ganesha {
        (nfs_start_script(), NFS_START_NAME)
    } else {
        (samba_start_script(), SAMBA_START_NAME)
    }
}

/// argv (utan `ip netns exec`) som startar filservern.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let (script, name) = start_of(n.ns.services[index].engine);
    [
        "sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        name.to_string(),
        crate::services::paths(&n.name, index).dir,
    ]
    .to_vec()
}

/// Motorn som ett av filserverns startskript startar.
pub fn start_engine(script: &str, name: &str) -> Option<ServiceEngine> {
    [ServiceEngine::Samba, ServiceEngine::Ganesha]
        .into_iter()
        .find(|e| start_of(*e) == (script, name))
}

/// Loggfilerna som liveinfon visar.
pub fn log_paths(e: ServiceEngine, dir: &str) -> Vec<(&'static str, String)> {
    let log = if e == ServiceEngine::Ganesha {
        ("ganesha.log", format!("{dir}/log/ganesha.log"))
    } else {
        ("smbd.log", format!("{dir}/log/smbd.log"))
    };
    vec![log, ("error.log", format!("{dir}/error.log"))]
}

/// Problem med utdelningar, användare och nät, för `validate`.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    let users = users(s);
    for sh in &s.shares {
        let name = sh.name.trim();
        if !share_ok(name) {
            out.push(format!(
                "\"{name}\" är inget giltigt utdelningsnamn (gemener, siffror, - och _), så den \
                 hoppas över."
            ));
            continue;
        }
        if seen.contains(&name) {
            out.push(format!(
                "Det finns två utdelningar \"{name}\"; bara den första används."
            ));
        }
        seen.push(name);
        // I en domän prövas namnen mot domänen (se `crate::ad`).
        if crate::ad::is_member(s) {
            continue;
        }
        if s.engine == ServiceEngine::Ganesha {
            if !sh.users.is_empty() {
                out.push(format!(
                    "NFS har ingen inloggning, så användarlistan för \"{name}\" gäller inte. \
                     Begränsa med tillåtna nät."
                ));
            }
            continue;
        }
        for u in &sh.users {
            if !users.iter().any(|x| x.0 == u.trim()) {
                out.push(format!(
                    "Utdelningen \"{name}\" tillåter \"{}\", som inte är en användare.",
                    u.trim()
                ));
            }
        }
        if !sh.users.is_empty() && !sh.users.iter().any(|u| users.iter().any(|x| x.0 == u.trim())) {
            out.push(format!(
                "Ingen av användarna för \"{name}\" finns, så utdelningen stängs av."
            ));
        }
    }
    if shares(s).is_empty() {
        out.push("Filservern har ingen utdelning.".into());
    }
    if s.shares.len() > MAX_SHARES {
        out.push(format!(
            "Högst {MAX_SHARES} utdelningar används; resten hoppas över."
        ));
    }
    if s.engine == ServiceEngine::Ganesha && !s.ad_realm.trim().is_empty() {
        out.push("NFS kan inte gå med i en domän, så domänen gäller inte.".into());
    }
    if s.engine != ServiceEngine::Ganesha && !crate::ad::is_member(s) {
        out.extend(crate::mail::account_problems(s, "användare"));
        if s.accounts
            .iter()
            .any(|a| ["root", "nobody"].contains(&a.name.trim()))
        {
            out.push("Användarnamnen root och nobody hör till systemet och hoppas över.".into());
        }
        if users.is_empty() {
            out.push("Filservern har ingen användare, så ingen kan logga in.".into());
        }
    }
    for n in &s.allowed_networks {
        if !n.trim().is_empty() && crate::postgres::network_ok(n.trim()).is_none() {
            out.push(format!(
                "Nätet \"{}\" är inte giltigt (t.ex. 10.0.0.0/24).",
                n.trim()
            ));
        }
    }
    // Skrivs inget giltigt nät fast listan har poster blir den inte en spärr.
    if s.allowed_networks.iter().any(|n| !n.trim().is_empty()) && crate::postgres::networks(s).is_empty() {
        out.push("Inget av de tillåtna näten är giltigt, så alla nät får ansluta.".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Account, NodeKind, Topology};

    fn service(engine: ServiceEngine) -> Service {
        Service {
            kind: ServiceKind::Fileserver,
            engine,
            accounts: vec![Account {
                name: "anna".into(),
                password: "Password".into(),
                ..Account::default()
            }],
            shares: vec![
                Share {
                    name: "delad".into(),
                    users: vec!["anna".into()],
                    ..Share::default()
                },
                Share {
                    name: "stangd".into(),
                    read_only: true,
                    users: vec!["finns-inte".into()],
                },
                Share {
                    name: "a]\n[global".into(),
                    ..Share::default()
                },
            ],
            allowed_networks: vec!["10.0.0.0/24".into(), "x\nroot".into()],
            ..Service::default()
        }
    }

    fn node(s: Service) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "fil1".into();
        n.ns.services = vec![s];
        n
    }

    #[test]
    fn md4_och_nt_hash() {
        let hex = |b: [u8; 16]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex(md4(&[b'a'; 100])).len(), 32);
        assert_eq!(nt_hash("Password"), "A4F49C406510BDCAB6824EE7C30FD852");
    }

    #[test]
    fn samba_skriver_inga_losenord_och_stanger_tom_lista() {
        let n = node(service(ServiceEngine::Samba));
        let f = files(&n, 0);
        let get = |name: &str| f.iter().find(|x| x.0 == name).unwrap().1.clone();
        let conf = get("smb.conf");
        assert!(conf.contains("hosts allow = 127.0.0.1 10.0.0.0/24\n"), "{conf}");
        assert!(conf.contains("valid users = anna\n"));
        assert!(conf.contains("available = no\n"));
        assert!(!conf.contains("root\n") && conf.matches("[global]").count() == 1);
        assert!(get("smbpasswd").contains("anna:20000:"));
        assert!(f.iter().all(|x| !x.1.contains("Password") && file_ok(&x.0)));
        let argv = setup_argv(&n, 0, "labb");
        assert!(argv.iter().all(|a| !a.contains("Password")));
        assert!(crate::svcdata::dir_ok(&argv[5]), "{}", argv[5]);
        assert!(
            problems(&n.ns.services[0])
                .iter()
                .any(|p| p.contains("finns-inte"))
        );
    }

    #[test]
    fn nfs_bara_tillatna_nat_far_montera() {
        let n = node(service(ServiceEngine::Ganesha));
        let f = files(&n, 0);
        let conf = &f.iter().find(|x| x.0 == "ganesha.conf").unwrap().1;
        assert!(conf.contains("Access_Type = NONE;"));
        assert!(
            conf.contains("Clients = 10.0.0.0/24; Access_Type = RO;"),
            "{conf}"
        );
        assert!(conf.contains("Pseudo = /delad;"));
        assert!(f.iter().all(|x| file_ok(&x.0)));
        assert_eq!(
            start_engine(nfs_start_script(), NFS_START_NAME),
            Some(ServiceEngine::Ganesha)
        );
        assert_eq!(start_engine(nfs_start_script(), SAMBA_START_NAME), None);
    }
}
