//! Telefonväxeln: Asterisk (`chan_pjsip`) i nodens namnrymd.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     etc/asterisk.conf    pekar ut alla kataloger nedan
//!     etc/pjsip.conf       anknytningarna med lösenord (bara root läser)
//!     etc/extensions.conf  numren, ringgruppen och testnumren
//!     log/cdr-csv/Master.csv   samtalslistan (ny vid varje bygge)
//!     run/ db/ spool/ keys/ lib/
//!     service.pid, error.log
//! ```
//!
//! Alla kataloger står i `asterisk.conf`, så datorns `/etc/asterisk`,
//! `/var/lib/asterisk` och en körande Asterisk på datorn rörs inte. Bara
//! modulerna i listan laddas: inget AMI, ARI eller HTTP.

use std::path::Path;

use crate::model::{Node, Topology};
use crate::voip::{self, ECHO_NUMBER, PBX_RTP, SIP_PORT, TALK_NUMBER};

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-vaxel";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-vaxel-start";
pub const PROGRAM: &str = "/usr/sbin/asterisk";

const MODULES: &[&str] = &[
    "res_geolocation",
    "res_statsd",
    "res_pjproject",
    "res_sorcery_config",
    "res_sorcery_memory",
    "res_sorcery_astdb",
    "res_pjsip",
    "res_pjsip_pubsub",
    "res_pjsip_session",
    "res_pjsip_sdp_rtp",
    "res_pjsip_authenticator_digest",
    "res_pjsip_endpoint_identifier_user",
    "res_pjsip_registrar",
    "res_pjsip_caller_id",
    "res_pjsip_nat",
    "res_pjsip_rfc3326",
    "chan_pjsip",
    "res_rtp_asterisk",
    "res_timing_timerfd",
    "bridge_simple",
    "bridge_native_rtp",
    "pbx_config",
    "app_dial",
    "app_echo",
    "app_playback",
    "codec_ulaw",
    "codec_alaw",
    "codec_gsm",
    "format_gsm",
    "format_pcm",
    "format_wav",
    "func_callerid",
    "cdr_csv",
];

pub fn installed() -> bool {
    Path::new(PROGRAM).is_file()
}

/// Modulkatalogen för den här arkitekturen.
fn module_dir() -> String {
    let arch = format!("/usr/lib/{}-linux-gnu/asterisk/modules", std::env::consts::ARCH);
    if Path::new(&arch).is_dir() || !Path::new("/usr/lib/asterisk/modules").is_dir() {
        arch
    } else {
        "/usr/lib/asterisk/modules".into()
    }
}

fn asterisk_conf(d: &str) -> String {
    format!(
        "; Nätlabb: telefonväxelns kataloger.\n\
         [directories]\n\
         astetcdir => {d}/etc\n\
         astmoddir => {m}\n\
         astvarlibdir => {d}/lib\n\
         astdbdir => {d}/db\n\
         astkeydir => {d}/keys\n\
         astdatadir => /usr/share/asterisk\n\
         astagidir => {d}/lib\n\
         astspooldir => {d}/spool\n\
         astrundir => {d}/run\n\
         astlogdir => {d}/log\n\
         astsbindir => /usr/sbin\n",
        m = module_dir()
    )
}

fn pjsip_conf(t: &Topology, n: &Node) -> String {
    let mut out = format!(
        "; Nätlabb: anknytningarna.\n\
         [transport-udp]\n\
         type=transport\n\
         protocol=udp\n\
         bind=0.0.0.0:{SIP_PORT}\n\
         tos=cs3\n"
    );
    for (_, p) in voip::phones_of(t, n) {
        let number = &p.number;
        let password = voip::password_or_default(&p.password);
        let name = voip::display_name(&p.name);
        let name = if name.is_empty() { number.clone() } else { name };
        out.push_str(&format!(
            "[{number}]\n\
             type=endpoint\n\
             context=telefoner\n\
             disallow=all\n\
             allow=ulaw,alaw\n\
             auth=auth{number}\n\
             aors={number}\n\
             callerid=\"{name}\" <{number}>\n\
             direct_media=no\n\
             rtp_symmetric=yes\n\
             force_rport=yes\n\
             rewrite_contact=yes\n\
             tos_audio=ef\n\
             [auth{number}]\n\
             type=auth\n\
             auth_type=userpass\n\
             username={number}\n\
             password={password}\n\
             [{number}]\n\
             type=aor\n\
             max_contacts=1\n\
             remove_existing=yes\n"
        ));
    }
    out
}

fn extensions_conf(t: &Topology, n: &Node, ring_group: &str) -> String {
    let mut out = String::from("; Nätlabb: numren.\n[telefoner]\n");
    let phones = voip::phones_of(t, n);
    for (_, p) in &phones {
        let x = &p.number;
        out.push_str(&format!(
            "exten => {x},1,Dial(PJSIP/{x},30)\n same => n,Hangup()\n"
        ));
    }
    let g = ring_group.trim();
    if voip::number_ok(g) && !phones.is_empty() && phones.iter().all(|x| x.1.number != g) {
        let all: Vec<String> = phones.iter().map(|x| format!("PJSIP/{}", x.1.number)).collect();
        out.push_str(&format!(
            "exten => {g},1,Dial({},30)\n same => n,Hangup()\n",
            all.join("&")
        ));
    }
    out.push_str(&format!(
        "exten => {ECHO_NUMBER},1,Answer()\n same => n,Echo()\n\
         exten => {TALK_NUMBER},1,Answer()\n same => n,Wait(1)\n \
         same => n(igen),Playback(demo-congrats)\n same => n,Goto(igen)\n"
    ));
    out
}

/// Filerna i `etc/`.
pub fn files(t: &Topology, n: &Node, index: usize) -> Vec<(&'static str, String)> {
    let s = &n.ns.services[index];
    let d = crate::services::paths(&n.name, index).dir;
    let mut modules = String::from("[modules]\nautoload=no\n");
    for m in MODULES {
        modules.push_str(&format!("load = {m}.so\n"));
    }
    vec![
        ("asterisk.conf", asterisk_conf(&d)),
        ("modules.conf", modules),
        (
            "logger.conf",
            "[logfiles]\nmessages => notice,warning,error\n".into(),
        ),
        (
            "rtp.conf",
            format!("[general]\nrtpstart={}\nrtpend={}\n", PBX_RTP.0, PBX_RTP.1),
        ),
        (
            "cdr.conf",
            "[general]\nenable=yes\n[csv]\nloguniqueid=yes\n".into(),
        ),
        ("pjsip.conf", pjsip_conf(t, n)),
        ("extensions.conf", extensions_conf(t, n, &s.ring_group)),
    ]
}

pub fn file_ok(name: &str) -> bool {
    matches!(
        name,
        "asterisk.conf"
            | "modules.conf"
            | "logger.conf"
            | "rtp.conf"
            | "cdr.conf"
            | "pjsip.conf"
            | "extensions.conf"
    )
}

/// Det fasta skriptet: skriver filerna (par av namn och base64).
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en telefonväxels filer.
set -e
d="$1"
shift
# Asterisk körs inte som root: paketets användare, annars nobody.
if id asterisk >/dev/null 2>&1; then u=asterisk; else u=nobody; fi
g=$(id -gn "$u")
# Det Asterisk får skriva i görs om från början, så att inga länkar följs.
rm -rf "$d/run" "$d/log" "$d/db" "$d/spool" "$d/keys" "$d/lib"
mkdir -p "$d/etc" "$d/run" "$d/log/cdr-csv" "$d/db" "$d/spool" "$d/keys" "$d/lib"
chmod 755 "$d"
# Filerna (med lösenorden) får växeln läsa men inte ändra.
chown root:"$g" "$d/etc"
chmod 750 "$d/etc"
while [ "$#" -ge 2 ]; do
    (umask 077; printf '%s' "$2" | base64 -d > "$d/etc/$1")
    chown root:"$g" "$d/etc/$1"
    chmod 640 "$d/etc/$1"
    shift 2
done
for x in run log log/cdr-csv db spool keys lib; do
    chown "$u:$g" "$d/$x"
    chmod 750 "$d/$x"
done
: > "$d/error.log"
"#
}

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
        v.push(name.to_string());
        v.push(crate::services::base64(&content));
    }
    v
}

/// Startskriptet: kör Asterisk och väntar tills SIP-porten lyssnar.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en telefonväxel (Asterisk) i tjänstekatalogen.
set -e
d="$1"
if id asterisk >/dev/null 2>&1; then u=asterisk; else u=nobody; fi
g=$(id -gn "$u")
setpriv --reuid="$u" --regid="$g" --clear-groups --no-new-privs -- \
    /usr/sbin/asterisk -C "$d/etc/asterisk.conf" -f </dev/null >>"$d/error.log" 2>&1 &
echo $! > "$d/service.pid"
i=0
while ! ss -lunH "sport = :5060" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 1200 ] || ! kill -0 "$(cat "$d/service.pid")" 2>/dev/null; then
        echo "Nätlabb: asterisk startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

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

/// Samtalslistan (CDR).
pub fn cdr_path(dir: &str) -> String {
    format!("{dir}/log/cdr-csv/Master.csv")
}

/// Loggfilerna som liveinfon visar.
pub fn log_paths(dir: &str) -> Vec<(&'static str, String)> {
    vec![
        ("samtal", cdr_path(dir)),
        ("messages", format!("{dir}/log/messages")),
        ("error.log", format!("{dir}/error.log")),
    ]
}
