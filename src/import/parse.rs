//! Delar upp texten i enheter, inställningsblock och CDP-/LLDP-grannar.
//! Indata är opålitlig. Rader med hemligheter kastas redan här: bara sorten
//! räknas, så att de varken kan hamna i ritningen eller i rapporten.

use std::collections::BTreeMap;

pub const MAX_LINE: usize = 500;
const MAX_LINES: usize = 20_000;
pub const MAX_DEVICES: usize = 100;
const MAX_NEIGHBORS: usize = 2000;

/// En rad under ett block.
#[derive(Clone, Debug)]
pub struct Line {
    pub no: usize,
    pub text: String,
}

/// En rad utan indrag och raderna under den.
#[derive(Clone, Debug)]
pub struct Block {
    pub head: Line,
    pub children: Vec<Line>,
}

#[derive(Clone, Debug, Default)]
pub struct Device {
    pub name: String,
    pub file: String,
    /// Utskriften kommer från Nätlabbs egen kommandorad.
    pub natlabb: bool,
    /// `! enhetstyp: switch` ur Nätlabbs utskrift.
    pub kind: String,
    pub blocks: Vec<Block>,
    /// `! Gi0/0 = eth0, kabel till pc1` ur Nätlabbs utskrift:
    /// (alias, Nätlabbs namn, grannen).
    pub hints: Vec<(String, String, String)>,
    /// `! VRRP 1 på Gi0/0.10: 10.0.0.1/24, prioritet 110, ingen preempt`.
    pub vrrp: Vec<String>,
    /// Portar i ett bond med aktiv/reserv (bara i Nätlabbs utskrift).
    pub backup: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Neighbor {
    /// Enheten utskriften kom från, tom om det inte går att veta.
    pub owner: String,
    /// Eget gränssnitt, i [`canon`]-form.
    pub local: String,
    pub device: String,
    /// Grannens gränssnitt, i [`canon`]-form, tomt om det inte känns igen.
    pub port: String,
    pub switch: bool,
    pub router: bool,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub devices: Vec<Device>,
    pub neighbors: Vec<Neighbor>,
    /// (enhet, sort) och hur många rader som kastades.
    pub secrets: BTreeMap<(String, &'static str), usize>,
    /// Det som inte gick att läsa alls.
    pub skipped: Vec<String>,
    /// Kablarna (grannarna) är alla som finns: ingenting annat gissas (se `super::project`).
    pub exact: bool,
    /// Enheter vars slag är givet, efter namn.
    pub kinds: BTreeMap<String, crate::model::NodeKind>,
}

/// Gränssnittets typ i full form och numret: `Gi0/1`, `GigabitEthernet 0/1`
/// och `gig0/1` blir alla `gigabitethernet0/1`.
pub fn canon(s: &str) -> Option<String> {
    let s: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let at = s.find(|c: char| c.is_ascii_digit())?;
    let (word, number) = s.split_at(at);
    if number.len() > 16
        || !number
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '/' | '.' | ':'))
    {
        return None;
    }
    const TYPES: [&str; 11] = [
        "gigabitethernet",
        "fastethernet",
        "tengigabitethernet",
        "twogigabitethernet",
        "hundredgige",
        "ethernet",
        "port-channel",
        "serial",
        "loopback",
        "vlan",
        "tunnel",
    ];
    let full = match word {
        "e" => "ethernet",
        "eth" => "ethernet",
        w if w.len() >= 2 => TYPES.iter().find(|t| t.starts_with(w))?,
        _ => return None,
    };
    Some(format!("{full}{number}"))
}

/// Sorten av hemlighet raden bär, om någon.
pub fn secret_kind(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    let w: Vec<&str> = lower.split_whitespace().collect();
    let first = w.first().copied().unwrap_or("");
    let has = |list: &[&str]| w.iter().any(|x| list.contains(x));
    if first == "snmp-server" && has(&["community", "user", "host"]) {
        return Some("SNMP-community eller SNMP-användare");
    }
    let ends = |list: &[&str]| w.iter().any(|x| list.iter().any(|e| x.ends_with(e)));
    if has(&["username"]) || ends(&["password", "passwd", "passphrase", "secret", "credentials"]) {
        return Some("lösenord eller hash");
    }
    // Ordet efter `authentication` är nyckeln själv, om det inte är ett känt val:
    // `ip nhrp authentication X`, `glbp 1 authentication text X`.
    // 802.1X-raderna på en port bär inga nycklar.
    let dot1x = first == "authentication" && w.get(1).is_some_and(|x| ["port-control", "event"].contains(x));
    let gate = first != "aaa"
        && !dot1x
        && w.iter()
            .position(|x| *x == "authentication")
            .and_then(|i| w.get(i + 1))
            .is_some_and(|next| !["message-digest", "mode", "key-chain", "null"].contains(next));
    if gate
        || ends(&["psk", "-key"])
        || has(&["key", "key-string", "community", "md5"])
        || (lower.contains("://") && lower.contains('@'))
    {
        return Some("nyckel");
    }
    None
}

/// Rensad rad: styrtecken bort och högst [`MAX_LINE`] tecken.
fn clean(raw: &str) -> String {
    raw.trim_end()
        .chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(MAX_LINE)
        .collect()
}

/// `R1#show run` eller `SW1>sh cdp nei det`.
fn prompt(line: &str) -> Option<(&str, String)> {
    let at = line.find(['#', '>'])?;
    let (name, rest) = line.split_at(at);
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let cmd = rest[1..].trim().to_ascii_lowercase();
    (ok && cmd.starts_with("sh")).then_some((name, cmd))
}

#[derive(Clone, Copy, PartialEq)]
enum Part {
    Config,
    Neighbors,
}

struct State<'a> {
    out: &'a mut Parsed,
    file: &'a str,
    part: Part,
    /// Namnet ur prompten, för det som följer.
    owner: String,
    dev: Device,
    entry: Neighbor,
    /// Raderna under en hemlig rad kastas också.
    drop_children: bool,
    /// Slutmarkören för en banner eller ett certifikat som hoppas över.
    skip_until: Option<(String, &'static str)>,
    /// Hemligheter som stod före `hostname`.
    pending_secrets: BTreeMap<&'static str, usize>,
}

impl State<'_> {
    fn secret(&mut self, kind: &'static str) {
        if self.dev.name.is_empty() {
            *self.pending_secrets.entry(kind).or_default() += 1;
        } else {
            *self.out.secrets.entry((self.dev.name.clone(), kind)).or_default() += 1;
        }
    }

    fn flush_entry(&mut self) {
        let mut e = std::mem::take(&mut self.entry);
        if e.device.is_empty() || e.local.is_empty() || self.out.neighbors.len() >= MAX_NEIGHBORS {
            return;
        }
        e.owner = self.owner.clone();
        self.out.neighbors.push(e);
    }

    fn flush_device(&mut self) {
        let dev = std::mem::take(&mut self.dev);
        for (kind, n) in std::mem::take(&mut self.pending_secrets) {
            let name = if dev.name.is_empty() {
                self.file.to_string()
            } else {
                dev.name.clone()
            };
            *self.out.secrets.entry((name, kind)).or_default() += n;
        }
        if dev.name.is_empty() {
            // Bara inledande rader utan `hostname`: ingen enhet.
            if dev.blocks.iter().any(|b| b.head.text.starts_with("interface ")) {
                self.out
                    .skipped
                    .push(format!("{}: ett avsnitt utan hostname togs inte med", self.file));
            }
            return;
        }
        if self.out.devices.len() >= MAX_DEVICES {
            self.out.skipped.push(format!(
                "{}: enheten {} togs inte med (högst {MAX_DEVICES} enheter)",
                self.file, dev.name
            ));
            return;
        }
        self.out.devices.push(dev);
    }

    fn neighbor_line(&mut self, t: &str) {
        let low = t.to_ascii_lowercase();
        let value = |key: &str| {
            low.starts_with(key)
                .then(|| t.get(key.len()..).unwrap_or("").trim().to_string())
        };
        if low.starts_with("---") {
            self.flush_entry();
        } else if let Some(v) = value("device id:") {
            if !self.entry.device.is_empty() {
                self.flush_entry();
            }
            self.entry.device = short_name(&v);
        } else if let Some(v) = value("local intf:") {
            if !self.entry.local.is_empty() {
                self.flush_entry();
            }
            self.entry.local = canon(&v).unwrap_or_default();
        } else if low.starts_with("chassis id:") {
            if !self.entry.port.is_empty() {
                self.flush_entry();
            }
        } else if let Some(v) = value("interface:") {
            // CDP: `Interface: Gi0/1,  Port ID (outgoing port): Gi0/2`.
            let local = v.split(',').next().unwrap_or("");
            self.entry.local = canon(local).unwrap_or_default();
            if let Some((_, port)) = v.split_once("(outgoing port):") {
                self.entry.port = canon(port).unwrap_or_default();
            }
        } else if let Some(v) = value("port id:") {
            self.entry.port = canon(&v).unwrap_or_default();
        } else if let Some(v) = value("port description:") {
            if self.entry.port.is_empty() {
                self.entry.port = canon(&v).unwrap_or_default();
            }
        } else if let Some(v) = value("system name:") {
            self.entry.device = short_name(&v);
        } else if low.starts_with("platform:") {
            if let Some((_, caps)) = low.split_once("capabilities:") {
                self.entry.switch = caps.contains("switch");
                self.entry.router = caps.split_whitespace().any(|c| c == "router");
            }
        } else if let Some(v) = value("system capabilities:") {
            let caps: Vec<String> = v.split([',', ' ']).map(str::to_ascii_lowercase).collect();
            self.entry.switch = caps.iter().any(|c| c == "b");
            self.entry.router = caps.iter().any(|c| c == "r");
        }
    }

    fn config_line(&mut self, no: usize, raw: &str) {
        let indent = raw.len() - raw.trim_start().len();
        let text = raw.trim();
        if let Some((end, _)) = &self.skip_until {
            if text.contains(end.as_str()) {
                self.skip_until = None;
            }
            return;
        }
        if text.is_empty() {
            return;
        }
        if let Some(comment) = text.strip_prefix('!') {
            self.comment(comment.trim());
            return;
        }
        if self.dev.natlabb && text == "end" {
            self.flush_device();
            return;
        }
        // Flerradiga texter och certifikat hoppas över i sin helhet.
        let low = text.to_ascii_lowercase();
        if indent == 0 && low.starts_with("banner ") {
            let mut words = text.split_whitespace().skip(2);
            let delim: String = match words.next() {
                Some(w) if w.starts_with("^C") => "^C".into(),
                Some(w) => w.chars().take(1).collect(),
                None => return,
            };
            let rest = text.split_once(delim.as_str()).map_or("", |(_, r)| r);
            if !rest.contains(delim.as_str()) {
                self.skip_until = Some((delim, "banner"));
            }
            self.push_skipped(no, "banner", "texten används inte");
            return;
        }
        if low.starts_with("certificate ") {
            self.skip_until = Some(("quit".into(), "certifikat"));
            self.secret("certifikat");
            return;
        }
        if self.drop_children && indent > 0 {
            return;
        }
        self.drop_children = false;
        if let Some(kind) = secret_kind(text) {
            self.secret(kind);
            self.drop_children = indent == 0;
            return;
        }
        if indent == 0 {
            if let Some(name) = text.strip_prefix("hostname ") {
                if !self.dev.name.is_empty() {
                    self.flush_device();
                }
                self.dev.name = name.split_whitespace().next().unwrap_or("").to_string();
                return;
            }
            if text == "end" {
                self.flush_device();
                return;
            }
            self.dev.blocks.push(Block {
                head: Line {
                    no,
                    text: text.to_string(),
                },
                children: Vec::new(),
            });
        } else if let Some(b) = self.dev.blocks.last_mut() {
            b.children.push(Line {
                no,
                text: text.to_string(),
            });
        }
    }

    fn push_skipped(&mut self, no: usize, text: &str, why: &str) {
        self.out
            .skipped
            .push(format!("{} rad {no}: \"{text}\": {why}", self.file));
    }

    fn comment(&mut self, c: &str) {
        if c.starts_with("Kommandorad (IOS-lik)") {
            if !self.dev.name.is_empty() {
                self.flush_device();
            }
            self.dev.natlabb = true;
        } else if self.dev.natlabb {
            if let Some(kind) = c.strip_prefix("enhetstyp: ") {
                self.dev.kind = kind.trim().to_string();
            } else if let Some((alias, rest)) = c.split_once(" = ")
                && let Some((name, peer)) = rest.split_once(", kabel till ")
                && let Some(alias) = canon(alias)
            {
                let peer = match peer.trim().strip_suffix(", aktiv/reserv") {
                    Some(p) => {
                        self.dev.backup.push(alias.clone());
                        p
                    }
                    None => peer.trim(),
                };
                self.dev
                    .hints
                    .push((alias, name.trim().to_string(), peer.to_string()));
            } else if let Some(v) = c.strip_prefix("VRRP ") {
                self.dev.vrrp.push(v.to_string());
            }
        }
    }
}

/// Namnet utan domän och serienummer: `SW2.lab.local` eller `SW2(FOC1)`.
fn short_name(s: &str) -> String {
    s.split(['.', '('])
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(63)
        .collect()
}

/// Läser en fil och lägger till det som hittas i `out`.
pub fn file(out: &mut Parsed, name: &str, text: &str) {
    let mut s = State {
        out,
        file: name,
        part: Part::Config,
        owner: String::new(),
        dev: Device {
            file: name.to_string(),
            ..Default::default()
        },
        entry: Neighbor::default(),
        drop_children: false,
        skip_until: None,
        pending_secrets: BTreeMap::new(),
    };
    let mut last_config = String::new();
    for (i, raw) in text.lines().enumerate() {
        if i >= MAX_LINES {
            s.out
                .skipped
                .push(format!("{name}: bara de första {MAX_LINES} raderna lästes"));
            break;
        }
        let line = clean(raw);
        s.dev.file = name.to_string();
        if !s.dev.name.is_empty() {
            last_config.clone_from(&s.dev.name);
        }
        if let Some((who, cmd)) = prompt(&line) {
            s.flush_entry();
            s.owner = who.to_string();
            if cmd.contains("cdp") || cmd.contains("lldp") {
                s.flush_device();
                s.part = Part::Neighbors;
            } else {
                s.part = Part::Config;
                s.drop_children = false;
            }
            continue;
        }
        let t = line.trim();
        let low = t.to_ascii_lowercase();
        if s.part == Part::Config
            && (low.starts_with("device id:")
                || low.starts_with("local intf:")
                || low.starts_with("chassis id:"))
        {
            s.flush_device();
            s.part = Part::Neighbors;
            if s.owner.is_empty() {
                s.owner.clone_from(&last_config);
            }
        } else if s.part == Part::Neighbors
            && (low.starts_with("building configuration")
                || low.starts_with("current configuration")
                || line.starts_with("hostname ")
                || line.starts_with("version "))
        {
            s.flush_entry();
            s.part = Part::Config;
            s.owner.clear();
        }
        match s.part {
            Part::Neighbors => s.neighbor_line(t),
            Part::Config => {
                if low.starts_with("building configuration") || low.starts_with("current configuration") {
                    continue;
                }
                s.config_line(i + 1, &line);
            }
        }
    }
    s.flush_entry();
    s.flush_device();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granssnittsnamn_blir_lika() {
        for s in ["Gi0/1", "GigabitEthernet0/1", "Gig 0/1", "gi0/1"] {
            assert_eq!(canon(s).as_deref(), Some("gigabitethernet0/1"), "{s}");
        }
        assert_eq!(canon("Fa0/24").as_deref(), Some("fastethernet0/24"));
        assert_eq!(canon("Po1").as_deref(), Some("port-channel1"));
        assert_eq!(canon("Vlan10").as_deref(), Some("vlan10"));
        assert_eq!(canon("eth0"), Some("ethernet0".into()));
        assert_eq!(canon("switch"), None);
        assert_eq!(canon("Gi0/1;rm"), None);
    }

    #[test]
    fn hemligheter_kanns_igen() {
        for s in [
            "enable secret 5 $1$abc",
            "username admin privilege 15 password 7 0822455D0A16",
            "snmp-server community hemlig RO",
            "neighbor 10.0.0.1 password hemlig",
            "ip ospf message-digest-key 1 md5 hemlig",
            "standby 1 authentication hemlig",
            "key-string hemlig",
            "tacacs-server key hemlig",
            "archive path ftp://u:p@host/x",
            "area-password hemlig",
            "ip nhrp authentication hemlig",
            "glbp 1 authentication text hemlig",
            "security wpa akm psk set-key ascii 0 hemlig",
        ] {
            assert!(secret_kind(s).is_some(), "{s}");
        }
        for s in [
            "switchport port-security",
            "service password-encryption",
            "aaa authentication login default local",
            "area 0 authentication message-digest",
            "ip ospf authentication",
            "ip address 10.0.0.1 255.255.255.0",
        ] {
            assert!(secret_kind(s).is_none(), "{s}");
        }
    }

    #[test]
    fn flera_enheter_och_grannar_i_en_fil() {
        let mut p = Parsed::default();
        file(
            &mut p,
            "alla.txt",
            "R1#show run\nhostname R1\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\nend\nhostname R2\nbanner motd ^C\nhostname FALSK\n^C\nend\nR2#show cdp neighbors detail\n-------\nDevice ID: R1.lab.local\nPlatform: cisco,  Capabilities: Router Switch IGMP\nInterface: GigabitEthernet0/1,  Port ID (outgoing port): GigabitEthernet0/0\n",
        );
        let names: Vec<&str> = p.devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["R1", "R2"]);
        assert_eq!(
            p.neighbors,
            [Neighbor {
                owner: "R2".into(),
                local: "gigabitethernet0/1".into(),
                device: "R1".into(),
                port: "gigabitethernet0/0".into(),
                switch: true,
                router: true,
            }]
        );
    }
}
