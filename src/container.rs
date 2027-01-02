//! Docker- och Podman-containrar som noder i labbet.
//!
//! En container startas med `--network none` (eller är en som redan finns),
//! och dess nätverksnamnrymd kopplas in med `ip netns attach <nod> <pid>`.
//! Därefter byggs den precis som en `Pc`: veth-par, adresser, gateway, rutter,
//! DHCP-klient och nftables, eftersom alla de kommandona körs med
//! `ip netns exec <nod>` med värdens egna program.
//!
//! Containrar som Nätlabb skapar får etiketten `natlabb=<märkning>` och tas
//! bort vid nedrivning. En befintlig container (`ContainerConfig::existing`)
//! kopplas bara in och ut.
//!
//! Alla containerkommandon körs som root genom hjälpprocessen, så att labbet
//! och listan i gränssnittet ser samma containrar (Podman har en egen samling
//! per användare).

use serde_json::Value;

use crate::model::{Engine, Node};

/// Etiketten som markerar containrar som Nätlabb skapat.
pub const LABEL: &str = "natlabb";

/// Avbilder att välja bland i gränssnittet: (avbild, beskrivning).
pub const CATALOG: &[(&str, &str)] = &[
    ("alpine:latest", "Liten Linux med sh, ping och ip (busybox)"),
    ("busybox:latest", "Minsta möjliga: sh, ping, wget, nc"),
    (
        "debian:stable-slim",
        "Debian med apt, för att installera egna verktyg",
    ),
    ("nginx:alpine", "Webbserver som svarar på port 80"),
    (
        "nicolaka/netshoot:latest",
        "Felsökning: tcpdump, curl, dig, iperf3, nmap",
    ),
];

/// Ett giltigt containernamn: `[A-Za-z0-9][A-Za-z0-9_.-]*`.
pub fn valid_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphanumeric())
        && c.all(|x| x.is_ascii_alphanumeric() || matches!(x, '_' | '.' | '-'))
}

/// Ett giltigt avbildsnamn: `[A-Za-z0-9][A-Za-z0-9./:_@-]*`.
pub fn valid_image(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphanumeric())
        && c.all(|x| x.is_ascii_alphanumeric() || matches!(x, '.' | '/' | ':' | '_' | '@' | '-'))
}

/// En container som Docker eller Podman känner till.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct ContainerInfo {
    pub engine: Engine,
    pub id: String,
    pub name: String,
    pub image: String,
    /// `running`, `exited`, `created` ...
    pub state: String,
    /// Värdet på etiketten `natlabb`, om containern har den.
    pub natlabb: Option<String>,
}

impl ContainerInfo {
    pub fn running(&self) -> bool {
        self.state == "running"
    }
}

/// `docker|podman ps -a --format json`: alla containrar, också stoppade.
pub fn ps_argv(engine: Engine) -> Vec<String> {
    [engine.program(), "ps", "-a", "--format", "json"]
        .map(String::from)
        .to_vec()
}

/// Tolkar utdata från `ps_argv`. Docker skriver ett JSON-objekt per rad,
/// Podman en JSON-lista; fälten heter också olika.
pub fn parse_ps(engine: Engine, stdout: &str) -> Vec<ContainerInfo> {
    let t = stdout.trim();
    let items: Vec<Value> = if t.starts_with('[') {
        serde_json::from_str::<Vec<Value>>(t).unwrap_or_default()
    } else {
        t.lines()
            .filter_map(|l| serde_json::from_str(l.trim()).ok())
            .collect()
    };
    items.iter().filter_map(|v| info(engine, v)).collect()
}

fn info(engine: Engine, v: &Value) -> Option<ContainerInfo> {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let id = if v.get("Id").is_some() { s("Id") } else { s("ID") };
    let name = match v.get("Names") {
        Some(Value::Array(a)) => a.first().and_then(Value::as_str).unwrap_or_default().to_string(),
        Some(Value::String(n)) => n.split(',').next().unwrap_or_default().to_string(),
        _ => String::new(),
    };
    let natlabb = match v.get("Labels") {
        Some(Value::Object(m)) => m.get(LABEL).and_then(Value::as_str).map(String::from),
        Some(Value::String(l)) => l
            .split(',')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == LABEL)
            .map(|(_, v)| v.to_string()),
        _ => None,
    };
    if id.is_empty() && name.is_empty() {
        return None;
    }
    Some(ContainerInfo {
        engine,
        id: id.chars().take(12).collect(),
        name,
        image: s("Image"),
        state: s("State").to_lowercase(),
        natlabb,
    })
}

/// Containrarna som JSON-lista (för `Request::ListContainers`).
pub fn list_json(infos: &[ContainerInfo]) -> Value {
    Value::Array(
        infos
            .iter()
            .map(|c| {
                serde_json::json!({
                    "name": c.name, "engine": c.engine.program(), "image": c.image,
                    "state": c.state, "natlabb": c.natlabb,
                })
            })
            .collect(),
    )
}

/// Ett interaktivt skal i containern (kräver root, som övriga terminaler).
pub fn console_argv(n: &Node) -> Vec<String> {
    let e = n.container.engine.program();
    vec![
        e.into(),
        "exec".into(),
        "-it".into(),
        n.container_name().into(),
        "sh".into(),
    ]
}

/// Namnet på skriptet som hämtar avbilden (`$0` i `sh -c`).
pub const PULL_NAME: &str = "natlabb-ct-pull";
/// Skriptet som kopplar in containerns namnrymd (`$0` = `ATTACH_NAME`).
pub const ATTACH_NAME: &str = "natlabb-ct-attach";
/// Skriptet som tar bort en container Nätlabb skapat (`$0` = `RM_NAME`).
pub const RM_NAME: &str = "natlabb-ct-rm";

/// Hämtar avbilden om den inte redan finns. Argument: motor, avbild.
/// Kan ta flera minuter (se `timeout_secs`).
pub const PULL_SCRIPT: &str = r#""$1" image inspect "$2" >/dev/null 2>&1 || "$1" pull "$2""#;

/// Kopplar in containerns namnrymd som `ip netns attach`. Argument: motor,
/// namnrymd, containernamn.
pub const ATTACH_SCRIPT: &str = r#"pid=$("$1" inspect --type container -f '{{.State.Pid}}' "$3" 2>/dev/null); if [ -z "$pid" ] || [ "$pid" = 0 ]; then echo "Containern $3 finns inte eller kör inte. Starta den först." >&2; exit 1; fi; ip netns attach "$2" "$pid""#;

/// Tar bara bort containrar som bär etiketten `natlabb`. Argument: motor,
/// containernamn. Podman får `-t 0` så att den inte väntar 10 s på SIGTERM.
pub const RM_SCRIPT: &str = r#"if [ -n "$("$1" inspect --type container -f '{{index .Config.Labels "natlabb"}}' "$2" 2>/dev/null)" ]; then case "$1" in podman) "$1" rm -f -t 0 "$2";; *) "$1" rm -f "$2";; esac; fi"#;

/// Hämta avbilden om den saknas lokalt.
pub fn pull_argv(engine: Engine, image: &str) -> Vec<String> {
    ["sh", "-c", PULL_SCRIPT, PULL_NAME, engine.program(), image]
        .map(String::from)
        .to_vec()
}

/// Kopplar containerns namnrymd till namnet `ns` (som `ip netns add`).
pub fn attach_argv(n: &Node) -> Vec<String> {
    [
        "sh",
        "-c",
        ATTACH_SCRIPT,
        ATTACH_NAME,
        n.container.engine.program(),
        &n.name,
        n.container_name(),
    ]
    .map(String::from)
    .to_vec()
}

/// Tar bort containern om Nätlabb skapat den (etiketten `natlabb`).
pub fn rm_argv(engine: Engine, name: &str) -> Vec<String> {
    ["sh", "-c", RM_SCRIPT, RM_NAME, engine.program(), name]
        .map(String::from)
        .to_vec()
}

/// Värdet på etiketten `natlabb`: märket för labbet, eller `natlabb` utan märke.
pub fn label_value(mark: Option<&str>) -> String {
    match mark {
        Some(m) if !m.is_empty() => m.to_string(),
        _ => LABEL.to_string(),
    }
}

/// Värdnamn i containern: nodens namn, med tecken som inte får vara i ett värdnamn utbytta.
pub fn hostname(node: &str) -> String {
    let h: String = node
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    if h.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        h
    } else {
        format!("n{h}")
    }
}

/// Startar en ny container utan nätverk. `-i -t` håller skal-avbildar (alpine) vid liv.
pub fn run_argv(n: &Node, mark: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = [
        n.container.engine.program(),
        "run",
        "-d",
        "-i",
        "-t",
        "--name",
        n.container_name(),
        "--hostname",
        &hostname(&n.name),
        "--network",
        "none",
        "--label",
        &format!("{LABEL}={}", label_value(mark)),
        "--cap-add",
        "NET_ADMIN",
        "--cap-add",
        "NET_RAW",
        n.container.image.trim(),
    ]
    .map(String::from)
    .to_vec();
    a.extend(n.container.command.iter().cloned());
    a
}

/// Hur länge ett containerkommando får ta, om längre än standardens 30 s:
/// att hämta en avbild kan ta minuter.
pub fn timeout_secs(argv: &[String]) -> Option<u64> {
    match argv {
        [ip, netns, exec, _, rest @ ..] if ip == "ip" && netns == "netns" && exec == "exec" => {
            timeout_secs(rest)
        }
        [sh, c, _, name, ..] if sh == "sh" && c == "-c" && name == PULL_NAME => Some(600),
        [sh, c, _, name, ..] if sh == "sh" && c == "-c" => {
            crate::ad::timeout_secs(name).or_else(|| crate::k8s::timeout_secs(name))
        }
        [e, run, ..] if run == "run" && Engine::from_program(e).is_some() => Some(120),
        _ => None,
    }
}

/// De senaste raderna ur containerns logg.
pub fn logs_argv(n: &Node) -> Vec<String> {
    let e = n.container.engine.program();
    [e, "logs", "--tail", "200", n.container_name()]
        .map(String::from)
        .to_vec()
}

pub fn start_argv(n: &Node) -> Vec<String> {
    [n.container.engine.program(), "start", n.container_name()]
        .map(String::from)
        .to_vec()
}

pub fn stop_argv(n: &Node) -> Vec<String> {
    [
        n.container.engine.program(),
        "stop",
        "-t",
        "2",
        n.container_name(),
    ]
    .map(String::from)
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_lines_and_podman_array() {
        let d = r#"{"ID":"4ccd5ac80de7","Image":"alpine","Labels":"a=b,natlabb=lab1","Names":"dj","State":"running"}
{"ID":"99","Image":"nginx","Labels":"","Names":"web","State":"exited"}"#;
        let v = parse_ps(Engine::Docker, d);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].name, "dj");
        assert_eq!(v[0].natlabb.as_deref(), Some("lab1"));
        assert!(v[0].running());
        assert_eq!(v[1].natlabb, None);

        let p = r#"[{"Id":"1068b832429b5eff3561","Names":["pj"],"Image":"docker.io/library/alpine:latest","State":"running","Labels":{"natlabb":"x"}}]"#;
        let v = parse_ps(Engine::Podman, p);
        assert_eq!(v[0].name, "pj");
        assert_eq!(v[0].id, "1068b832429b");
        assert_eq!(v[0].natlabb.as_deref(), Some("x"));
        assert!(parse_ps(Engine::Podman, "").is_empty());
    }
}
