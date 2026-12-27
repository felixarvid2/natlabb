//! Mäklaren: mosquitto i nodens namnrymd, som en egen användare.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     etc/mosquitto.conf, acl, passwd   (root:mosquitto, 0640; lösenorden hashade)
//!     etc/server.pem, server.key        certifikatet från labbets CA (med TLS)
//!     data/                             mosquittos egna beständighetsfiler
//!     motor.json                        regelmotorns inställningar (bara root)
//!     motor.jsonl                       det regelmotorn ser (läses av `state`)
//!     service.pid, motor.pid, error.log, motor.log
//! ```
//!
//! Root skriver aldrig i `data/`, som mosquitto äger. Loggarna öppnas av root
//! i root-ägda mappar.

use std::fmt::Write as _;
use std::num::NonZeroU32;

use crate::iot::agent::{EngineConfig, Rule};
use crate::iot::{self, ENGINE_USER, MqttRule, RuleOp};
use crate::model::{Node, Service, Topology};

/// `$0` i skriptet som skriver filerna.
pub const SETUP_NAME: &str = "natlabb-mqtt";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-mqtt-start";
/// `$0` i skriptet som skickar ett kommando.
pub const SEND_NAME: &str = "natlabb-iot-skicka";
/// Ordet i `motor.json` som skriptet byter mot motorns lösenord.
pub const PASSWORD_MARK: &str = "@PW@";

pub fn installed() -> bool {
    crate::deps::find_in_path("mosquitto").is_some()
        && crate::deps::find_in_path("mosquitto_passwd").is_some()
}

/// Porten mäklaren lyssnar på.
pub fn port(s: &Service) -> u16 {
    match s.port {
        0 if s.https => iot::TLS_PORT,
        0 => iot::PORT,
        p => p,
    }
}

/// Mäklarens `$7$`-hash (PBKDF2 med SHA-512). Saltet följer av namn och
/// lösenord, så att samma ritning ger samma kommandon.
pub fn password_hash(node: &str, user: &str, password: &str) -> String {
    let salt = ring::digest::digest(
        &ring::digest::SHA256,
        format!("{node}\0{user}\0{password}").as_bytes(),
    );
    let salt = &salt.as_ref()[..12];
    let mut hash = [0u8; 64];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA512,
        NonZeroU32::new(101).expect("101 är inte noll"),
        salt,
        password.as_bytes(),
        &mut hash,
    );
    format!(
        "$7$101${}${}",
        crate::services::base64_bytes(salt),
        crate::services::base64_bytes(&hash)
    )
}

fn passwd(n: &Node, s: &Service) -> String {
    let mut out = String::from("# Nätlabb: användarna (lösenorden är hashade).\n");
    for a in iot::accounts(s) {
        let _ = writeln!(
            out,
            "{}:{}",
            a.name,
            password_hash(&n.name, &a.name, iot::password_or_default(&a.password))
        );
    }
    out
}

fn acl(s: &Service) -> String {
    let mut out = String::from("# Nätlabb: vem som får läsa och skriva vad.\n");
    if s.mqtt_acl.is_empty() {
        return out;
    }
    // Rader före första `user` gäller anonyma.
    let valid = |a: &&iot::MqttAcl| iot::topic_ok(&a.topic, true);
    for a in s.mqtt_acl.iter().filter(valid).filter(|a| a.user.is_empty()) {
        let _ = writeln!(out, "topic {} {}", a.access.word(), a.topic);
    }
    let _ = writeln!(out, "\nuser {ENGINE_USER}\ntopic readwrite #");
    let mut users: Vec<&str> = Vec::new();
    for a in s.mqtt_acl.iter().filter(valid) {
        if iot::user_ok(&a.user) && !users.contains(&a.user.as_str()) {
            users.push(&a.user);
        }
    }
    for u in users {
        let _ = writeln!(out, "\nuser {u}");
        for a in s.mqtt_acl.iter().filter(valid).filter(|a| a.user == u) {
            let _ = writeln!(out, "topic {} {}", a.access.word(), a.topic);
        }
    }
    out
}

fn conf(d: &str, s: &Service) -> String {
    let mut out = format!(
        "# Nätlabb: MQTT-mäklaren.\n\
         per_listener_settings false\n\
         listener {}\n\
         protocol mqtt\n\
         allow_anonymous {}\n\
         password_file {d}/etc/passwd\n\
         persistence true\n\
         persistence_location {d}/data/\n\
         log_dest stderr\n\
         max_packet_size 65536\n",
        port(s),
        s.mqtt_anonymous
    );
    if !s.mqtt_acl.is_empty() {
        let _ = writeln!(out, "acl_file {d}/etc/acl");
    }
    if s.https {
        let _ = writeln!(out, "certfile {d}/etc/server.pem\nkeyfile {d}/etc/server.key");
    }
    out
}

/// Regeln `r` som motorn kör den, eller varför den inte går.
pub fn rule(t: &Topology, broker: &Node, r: &MqttRule) -> Result<Rule, String> {
    let find = |name: &str| {
        iot::devices_of(t, broker)
            .into_iter()
            .find(|x| x.name == name)
            .ok_or_else(|| format!("{name} är ingen IoT-enhet hos mäklaren"))
    };
    let sensor = find(&r.sensor)?;
    let target = find(&r.device)?;
    let kind = |n: &Node| n.ns.iot.as_ref().map(|c| c.kind).unwrap_or_default();
    if kind(target).is_sensor() {
        return Err(format!("{} är en sensor och tar inga kommandon", r.device));
    }
    if kind(target).state_after(&r.command).is_none() {
        return Err(format!(
            "{} förstår bara kommandona {}",
            r.device,
            kind(target).commands().join(" och ")
        ));
    }
    let value = r.value.trim();
    if value.is_empty() || value.len() > 32 || value.chars().any(char::is_control) {
        return Err("värdet saknas".into());
    }
    if r.op != RuleOp::Lika && value.parse::<f64>().is_err() {
        return Err(format!("{value} är inget tal"));
    }
    Ok(Rule {
        topic: iot::data_topic(sensor),
        field: kind(sensor).field().to_string(),
        op: r.op,
        value: value.to_string(),
        command_topic: iot::command_topic(target),
        command: r.command.clone(),
    })
}

/// Regelmotorns inställningar, med [`PASSWORD_MARK`] i stället för lösenordet.
fn engine_config(t: &Topology, n: &Node, s: &Service) -> String {
    let c = EngineConfig {
        // Motorn kör hos mäklaren; TLS-namnet är nodens adress.
        connect: "127.0.0.1".into(),
        name: crate::radius::addresses(t, n)
            .first()
            .map_or_else(|| "127.0.0.1".into(), |a| a.to_string()),
        port: port(s),
        tls: s.https,
        user: ENGINE_USER.into(),
        password: PASSWORD_MARK.into(),
        rules: s.mqtt_rules.iter().filter_map(|r| rule(t, n, r).ok()).collect(),
    };
    let mut out = serde_json::to_string(&c).unwrap_or_default();
    out.push('\n');
    out
}

/// Det fasta skriptet: skriver mäklarens filer (mosquitto.conf, acl, passwd och
/// motorns inställningar, alla base64). Det tar inte bort något: `etc/` är
/// root-ägd och filerna skrivs över.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en MQTT-mäklares filer.
set -e
d="$1"
# mosquitto körs inte som root: paketets användare, annars nobody.
if id mosquitto >/dev/null 2>&1; then u=mosquitto; else u=nobody; fi
g=$(id -gn "$u")
mkdir -p "$d/etc" "$d/data"
chmod 755 "$d"
chown root:"$g" "$d/etc"
chmod 750 "$d/etc"
put() {
    (umask 077; printf '%s' "$2" | base64 -d > "$d/etc/$1")
    chown root:"$g" "$d/etc/$1"
    chmod 640 "$d/etc/$1"
}
put mosquitto.conf "$2"
put acl "$3"
put passwd "$4"
# Regelmotorns eget lösenord, nytt vid varje bygge. Det går aldrig som argument.
m=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
(
    umask 077
    printf 'natlabb-motor:%s\n' "$m" > "$d/etc/motor.pw"
    mosquitto_passwd -U "$d/etc/motor.pw" >/dev/null 2>&1
    cat "$d/etc/motor.pw" >> "$d/etc/passwd"
    t=$(printf '%s' "$5" | base64 -d)
    printf '%s%s%s\n' "${t%%@PW@*}" "$m" "${t#*@PW@}" > "$d/motor.json"
)
chown "$u:$g" "$d/data"
chmod 750 "$d/data"
(umask 022; : > "$d/error.log"; : > "$d/motor.log"; : > "$d/motor.jsonl")
"#
}

pub fn setup_argv(t: &Topology, n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let d = crate::services::paths(&n.name, index).dir;
    [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        d.clone(),
        crate::services::base64(&conf(&d, s)),
        crate::services::base64(&acl(s)),
        crate::services::base64(&passwd(n, s)),
        crate::services::base64(&engine_config(t, n, s)),
    ]
    .to_vec()
}

/// Startskriptet: kopierar certifikatet, startar mosquitto, väntar på porten
/// och startar regelmotorn (`$2` = Nätlabbs program).
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en MQTT-mäklare (mosquitto) och dess regelmotor.
set -e
d="$1"
exe="$2"
port="$3"
if id mosquitto >/dev/null 2>&1; then u=mosquitto; else u=nobody; fi
g=$(id -gn "$u")
if grep -q '^certfile ' "$d/etc/mosquitto.conf"; then
    install -m 640 -o root -g "$g" "$d/tls/web.pem" "$d/etc/server.pem"
    install -m 640 -o root -g "$g" "$d/tls/web.key" "$d/etc/server.key"
fi
setpriv --reuid="$u" --regid="$g" --clear-groups --no-new-privs -- \
    mosquitto -c "$d/etc/mosquitto.conf" </dev/null >>"$d/error.log" 2>&1 &
echo $! > "$d/service.pid"
chmod 644 "$d/service.pid"
i=0
while ! ss -ltnH "sport = :$port" | grep -q .; do
    i=$((i + 1))
    if [ "$i" -ge 1200 ] || ! kill -0 "$(cat "$d/service.pid")" 2>/dev/null; then
        echo "Nätlabb: mosquitto startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
# Motorn slutar själv när mäklarens process är borta.
"$exe" iot-agent motor "$d/service.pid" <"$d/motor.json" >>"$d/motor.jsonl" 2>>"$d/motor.log" &
echo $! > "$d/motor.pid"
"#
}

pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
        crate::rstpd::exe(),
        port(&n.ns.services[index]).to_string(),
    ]
    .to_vec()
}

/// argv som stoppar regelmotorn.
pub fn stop_engine_argv(n: &Node, index: usize) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        crate::services::stop_script().to_string(),
        crate::services::STOP_NAME.to_string(),
        format!("{}/motor.pid", crate::services::paths(&n.name, index).dir),
    ]
    .to_vec()
}

/// Filen med det regelmotorn sett.
pub fn log_path(n: &Node, index: usize) -> String {
    format!("{}/motor.jsonl", crate::services::paths(&n.name, index).dir)
}

/// Loggfilerna som liveinfon visar.
pub fn log_paths(dir: &str) -> Vec<(&'static str, String)> {
    vec![
        ("error.log", format!("{dir}/error.log")),
        ("motor.log", format!("{dir}/motor.log")),
    ]
}

/// Skriptet som publicerar ett kommando med motorns uppgifter (i namnrymden).
pub fn send_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skickar ett kommando till ett styrdon.
set -e
exec "$2" iot-agent send "$3" "$4" <"$1/motor.json"
"#
}

/// argv (med `ip netns exec`) som publicerar `payload` i `topic`.
pub fn send_argv(n: &Node, index: usize, topic: &str, payload: &str) -> Vec<String> {
    let mut v: Vec<String> = ["ip", "netns", "exec", &n.name, "sh", "-c"]
        .map(String::from)
        .to_vec();
    v.extend([
        send_script().to_string(),
        SEND_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
        crate::rstpd::exe(),
        topic.to_string(),
        payload.to_string(),
    ]);
    v
}
