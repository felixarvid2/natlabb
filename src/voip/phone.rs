//! IP-telefonen: SIP-klienten baresip i nodens namnrymd, utan ljudkort.
//!
//! ```text
//! /run/natlabb/svc/<nod>/tel/
//!     config, accounts     inställningarna (accounts har lösenordet)
//!     ljud.wav             talet telefonen "säger", gjort av Nätlabb
//!     rec/                 det som kom fram, en fil per samtal
//!     service.pid, phone.log
//! ```
//!
//! Ljudet går mellan filer: källan är `ljud.wav`, uppspelningen en tom
//! `aubridge` och `sndfile` spelar in det som avkodas. Datorns ljudenheter
//! öppnas aldrig. Nätlabb styr telefonen genom `ctrl_tcp` på 127.0.0.1 inne i
//! namnrymden (`crate::voip::agent`).

use std::path::Path;

use crate::model::{Node, Topology};
use crate::voip::{self, DSCP_VOICE, PHONE_RTP};

pub const SETUP_NAME: &str = "natlabb-telefon";
pub const START_NAME: &str = "natlabb-telefon-start";
pub const BRIDGE_NAME: &str = "natlabb-telefon-brygga";
/// Underkommandot som gör talet.
pub const SOUND_COMMAND: &str = "telefon-ljud";
/// Porten för `ctrl_tcp` på loopback.
pub const CTRL_PORT: u16 = 4444;

pub fn installed() -> bool {
    crate::deps::find_in_path("baresip").is_some()
}

/// Telefonens katalog.
pub fn dir(node: &str) -> String {
    format!("{}/tel", crate::services::node_dir(node))
}

/// Är `d` en telefons katalog (`RUN_DIR/<nod>/tel`)?
pub fn dir_ok(d: &str) -> bool {
    crate::services::path_ok(d)
        && d.strip_prefix(crate::services::RUN_DIR)
            .and_then(|r| r.strip_prefix('/'))
            .and_then(|r| r.strip_suffix("/tel"))
            .is_some_and(|node| !node.is_empty() && !node.contains('/'))
}

fn module_dir() -> &'static str {
    let arch: &'static str = match std::env::consts::ARCH {
        "aarch64" => "/usr/lib/aarch64-linux-gnu/baresip/modules",
        _ => "/usr/lib/x86_64-linux-gnu/baresip/modules",
    };
    if Path::new("/usr/lib/baresip/modules").is_dir() || !Path::new(arch).is_dir() {
        "/usr/lib/baresip/modules"
    } else {
        arch
    }
}

fn config(d: &str) -> String {
    format!(
        "# Nätlabb: IP-telefon.\n\
         sip_listen 0.0.0.0:5060\n\
         module_path {m}\n\
         module g711.so\n\
         module aufile.so\n\
         module aubridge.so\n\
         module sndfile.so\n\
         module_app account.so\n\
         module_app menu.so\n\
         module_app ctrl_tcp.so\n\
         ctrl_tcp_listen 127.0.0.1:{CTRL_PORT}\n\
         audio_source aufile,{d}/ljud.wav\n\
         audio_player aubridge,tom\n\
         audio_alert aubridge,tom\n\
         ausrc_srate 8000\n\
         auplay_srate 8000\n\
         ausrc_channels 1\n\
         auplay_channels 1\n\
         snd_path {d}/rec\n\
         rtp_ports {}-{}\n\
         rtp_tos {}\n",
        PHONE_RTP.0,
        PHONE_RTP.1,
        DSCP_VOICE << 2,
        m = module_dir()
    )
}

fn accounts(t: &Topology, n: &Node) -> String {
    let Some(p) = voip::phone_of(n) else {
        return String::new();
    };
    let Some((_, pbx)) = voip::pbx_of(t, n) else {
        return String::new();
    };
    let name = voip::display_name(&p.name);
    let name = if name.is_empty() { n.name.clone() } else { name };
    format!(
        "\"{name}\" <sip:{number}@{pbx};transport=udp>;auth_user={number};auth_pass={};\
         regint=60;audio_codecs=pcmu,pcma;answermode=auto\n",
        voip::password_or_default(&p.password),
        number = p.number,
    )
}

/// Går telefonen att starta: giltigt nummer och en växel.
pub fn ready(t: &Topology, n: &Node) -> bool {
    voip::phone_of(n).is_some_and(|p| voip::number_ok(&p.number)) && voip::pbx_of(t, n).is_some()
}

pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en IP-telefons filer.
set -e
d="$1"
# baresip körs som nobody och får bara skriva inspelningarna.
g=$(id -gn nobody)
mkdir -p "$d/rec"
chown nobody:"$g" "$d/rec"
chmod 755 "$d" "$d/rec"
rm -f "$d"/rec/*.wav
printf '%s' "$2" | base64 -d > "$d/config"
chmod 644 "$d/config"
(umask 077; printf '%s' "$3" | base64 -d > "$d/accounts")
chown root:"$g" "$d/accounts"
chmod 640 "$d/accounts"
: > "$d/phone.log"
"#
}

pub fn setup_argv(t: &Topology, n: &Node) -> Vec<String> {
    let d = dir(&n.name);
    [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        d.clone(),
        crate::services::base64(&config(&d)),
        crate::services::base64(&accounts(t, n)),
    ]
    .to_vec()
}

/// argv som gör talet: en egen röst per nummer.
pub fn sound_argv(n: &Node) -> Vec<String> {
    let number = voip::phone_of(n).map(|p| p.number.clone()).unwrap_or_default();
    vec![
        crate::rstpd::exe(),
        SOUND_COMMAND.to_string(),
        dir(&n.name),
        number,
    ]
}

pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en IP-telefon (baresip) och väntar tills den går att styra.
set -e
d="$1"
# Signaleringen märks CS3 (baresip märker bara ljudet).
nft -f - <<'NFT' || echo "Nätlabb: signaleringen kunde inte märkas" >>"$d/phone.log"
table ip natlabbtel
delete table ip natlabbtel
table ip natlabbtel {
    chain ut {
        type filter hook output priority mangle;
        udp dport 5060 ip dscp set cs3
    }
}
NFT
cd "$d/rec"
setpriv --reuid=nobody --regid="$(id -gn nobody)" --clear-groups --no-new-privs -- \
    baresip -f "$d" </dev/null >>"$d/phone.log" 2>&1 &
echo $! > "$d/service.pid"
i=0
while ! ss -ltnH "sport = :4444" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 1200 ] || ! kill -0 "$(cat "$d/service.pid")" 2>/dev/null; then
        echo "Nätlabb: baresip startade inte" >>"$d/phone.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som startar telefonen.
pub fn start_argv(n: &Node) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        dir(&n.name),
    ]
    .to_vec()
}

/// argv som stoppar telefonen (samma skript som tjänsterna).
pub fn stop_argv(node: &str) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        crate::services::stop_script().to_string(),
        crate::services::STOP_NAME.to_string(),
        format!("{}/service.pid", dir(node)),
    ]
    .to_vec()
}

/// Skriptet som bryggar uppkopplingen med datorn bakom telefonen. Taggade
/// ramar går till telefonens VLAN-gränssnitt före bryggan.
pub fn bridge_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: telefonens två portar som en liten switch.
set -e
ip link show br0 >/dev/null 2>&1 || ip link add name br0 type bridge
for i do
    ip link set "$i" master br0
    ip link set "$i" up
done
ip link set br0 up
"#
}

/// argv (utan `ip netns exec`) för bryggan, `None` utan dator bakom.
pub fn bridge_argv(t: &Topology, n: &Node) -> Option<Vec<String>> {
    let ports = voip::passthrough(t, n.id);
    if ports.is_empty() {
        return None;
    }
    let mut v: Vec<String> = ["sh", "-c", bridge_script(), BRIDGE_NAME]
        .map(String::from)
        .to_vec();
    v.extend(ports);
    Some(v)
}

/// Loggen som liveinfon visar.
pub fn log_path(node: &str) -> String {
    format!("{}/phone.log", dir(node))
}

// ---- talet ----

/// Ett talliknande ljud, 60 s i 8 kHz: stavelser med grundton och övertoner,
/// pauser emellan. `seed` ger en egen röst.
pub fn speech(seed: u64) -> Vec<i16> {
    const RATE: usize = 8000;
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut random = move |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    let base = 110.0 + (seed % 7) as f32 * 18.0;
    let mut out: Vec<i16> = Vec::with_capacity(RATE * 60);
    let mut phase = 0.0f32;
    while out.len() < RATE * 60 {
        let len = RATE * (120 + random(180) as usize) / 1000;
        let pitch = base * (0.9 + random(30) as f32 / 100.0);
        let formant = 2.0 + random(6) as f32;
        for i in 0..len {
            phase += std::f32::consts::TAU * pitch / RATE as f32;
            let envelope = (std::f32::consts::PI * i as f32 / len as f32).sin();
            let mut v = 0.0;
            for h in 1..=10 {
                let h = h as f32;
                v += (phase * h).sin() / (1.0 + (h - formant).abs());
            }
            out.push((v * envelope * 3800.0).clamp(-30000.0, 30000.0) as i16);
        }
        let pause = if random(6) == 0 {
            450
        } else {
            40 + random(60) as usize
        };
        out.extend(std::iter::repeat_n(0, RATE * pause / 1000));
    }
    out.truncate(RATE * 60);
    out
}

/// En WAV-fil: 8 kHz, 16 bitar, mono.
pub fn wav(samples: &[i16]) -> Vec<u8> {
    let data = (samples.len() * 2) as u32;
    let mut v = Vec::with_capacity(44 + samples.len() * 2);
    v.extend_from_slice(b"RIFF");
    v.extend_from_slice(&(36 + data).to_le_bytes());
    v.extend_from_slice(b"WAVEfmt ");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&8000u32.to_le_bytes());
    v.extend_from_slice(&16000u32.to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(b"data");
    v.extend_from_slice(&data.to_le_bytes());
    for s in samples {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

/// `natlabb telefon-ljud KATALOG NUMMER`: skriver `ljud.wav`.
pub fn write_sound(d: &str, number: &str) -> anyhow::Result<()> {
    anyhow::ensure!(dir_ok(d), "ingen telefonkatalog");
    anyhow::ensure!(voip::number_ok(number), "inget nummer");
    let seed: u64 = number.parse()?;
    std::fs::write(format!("{d}/ljud.wav"), wav(&speech(seed)))?;
    Ok(())
}
