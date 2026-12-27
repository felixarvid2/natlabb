//! Tolkar MikroTik RouterOS (`/export`, version 6 och 7) till den gemensamma
//! beskrivningen. Indata är opålitlig: hemliga parametrar kastas redan vid
//! uppdelningen (bara sorten räknas) och allt är begränsat.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use super::device::{Device, Rule, Set, Side, cidr4, cidr6, contains, secret_value, secret_word};
use crate::model::{FirewallAction, FirewallProto, ForwardProto};

const MAX_LINES: usize = 20_000;
const MAX_COMMAND: usize = 4000;
const MAX_PARAMS: usize = 60;
const MAX_COMMANDS: usize = 10_000;
const MAX_VIDS: usize = 4094;

const NOT: &str = "stöds inte";

/// Käll-NAT per port: rad, text, källnät och om allt släpps ut.
type Sources = BTreeMap<String, (usize, String, Vec<(Ipv4Addr, u8)>, bool)>;

/// Ett kommando i en export.
#[derive(Debug, Default, Clone)]
struct Cmd {
    no: usize,
    /// T.ex. `ip firewall filter`.
    path: String,
    /// `add`, `set` ...
    verb: String,
    /// `[ find default-name=ether1 ]`.
    find: BTreeMap<String, String>,
    /// Ord utan `=`, t.ex. `set 0` eller `set ether1`.
    words: Vec<String>,
    params: Vec<(String, String)>,
}

impl Cmd {
    fn get(&self, key: &str) -> Option<&str> {
        self.params.iter().find(|p| p.0 == key).map(|p| p.1.as_str())
    }

    fn val(&self, key: &str) -> String {
        self.get(key).unwrap_or_default().to_string()
    }

    fn off(&self) -> bool {
        matches!(self.get("disabled"), Some("yes" | "true"))
    }

    fn yes(&self, key: &str) -> bool {
        matches!(self.get(key), Some("yes" | "true"))
    }

    /// Kommandot som text, utan hemligheter (de är redan borta).
    fn text(&self) -> String {
        let mut s = format!("/{} {}", self.path, self.verb);
        for (k, v) in &self.params {
            let quote = v.contains(char::is_whitespace);
            let v: String = v.chars().take(40).collect();
            if quote {
                s.push_str(&format!(" {k}=\"{v}\""));
            } else {
                s.push_str(&format!(" {k}={v}"));
            }
        }
        s.chars().take(100).collect()
    }

    /// Bara det ofarliga, för avsnitt som inte förstås.
    fn brief(&self) -> String {
        let mut s = format!("/{} {}", self.path, self.verb);
        if let Some(n) = self.get("name") {
            s.push_str(&format!(" name={n}"));
        }
        s.chars().take(100).collect()
    }
}

/// Delar texten i ord. `"..."` hålls ihop och `[ ... ]` blir ett ord med
/// hakparenteserna kvar.
fn words(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut depth = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' => quoted = false,
                '\\' => match chars.next() {
                    Some('n' | 'r' | 't') => cur.push(' '),
                    Some('_') => cur.push(' '),
                    Some(h) if h.is_ascii_hexdigit() && chars.peek().is_some_and(char::is_ascii_hexdigit) => {
                        let l = chars.next().unwrap_or('0');
                        let b = u8::from_str_radix(&format!("{h}{l}"), 16).unwrap_or(b'?');
                        if b.is_ascii_graphic() || b == b' ' {
                            cur.push(char::from(b));
                        }
                    }
                    Some(o) => cur.push(o),
                    None => {}
                },
                c => cur.push(c),
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            '[' => {
                depth += 1;
                cur.push(c);
            }
            ']' => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() && out.len() < MAX_PARAMS + 8 {
                    out.push(std::mem::take(&mut cur));
                }
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Vad läsningen av en enhet gav.
#[derive(Default)]
struct Raw {
    cmds: Vec<Cmd>,
    secrets: BTreeMap<&'static str, usize>,
    notes: Vec<(usize, String, &'static str)>,
}

/// Tar bort hemliga parametrar och lägger resten i `raw`.
fn keep(raw: &mut Raw, mut c: Cmd) {
    if c.path == "snmp community" {
        *raw.secrets
            .entry("SNMP-community eller SNMP-användare")
            .or_default() += 1;
        return;
    }
    let mut hidden = Vec::new();
    c.params.retain(|(k, v)| {
        let text = matches!(k.as_str(), "comment" | "name");
        let secret = if text {
            let low = v.to_ascii_lowercase();
            secret_value(v)
                || low
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|w| ["password", "passwd", "secret", "passphrase", "psk"].contains(&w))
        } else {
            secret_word(k) || secret_value(v)
        };
        // Skript kan ha lösenord var som helst.
        let script = matches!(
            k.as_str(),
            "source" | "on-event" | "script" | "up-script" | "down-script"
        );
        if secret {
            hidden.push(
                if k.contains("password") || k.contains("secret") || secret_value(v) {
                    "lösenord eller hash"
                } else {
                    "nyckel"
                },
            );
        }
        !(secret || script)
    });
    c.find.retain(|k, v| !secret_word(k) && !secret_value(v));
    c.words.retain(|w| !secret_value(w));
    for kind in hidden {
        *raw.secrets.entry(kind).or_default() += 1;
    }
    if raw.cmds.len() < MAX_COMMANDS {
        raw.cmds.push(c);
    }
}

/// Delar texten i enheter (en per exporthuvud) och kommandon.
fn read(text: &str) -> Vec<Raw> {
    let mut out = vec![Raw::default()];
    let mut path = String::new();
    let mut joined = String::new();
    let mut start = 0;
    for (i, raw) in text.lines().enumerate() {
        if i >= MAX_LINES {
            if let Some(r) = out.last_mut() {
                r.notes.push((i, String::new(), "bara de första raderna lästes"));
            }
            break;
        }
        let line: String = raw
            .trim()
            .chars()
            .map(|c| if c == '\t' { ' ' } else { c })
            .filter(|c| !c.is_control())
            .collect();
        if joined.is_empty() {
            if line.starts_with('#') {
                if line.contains("by RouterOS")
                    && out.last().is_some_and(|r| !r.cmds.is_empty())
                    && out.len() < 100
                {
                    out.push(Raw::default());
                    path.clear();
                }
                continue;
            }
            start = i + 1;
        }
        let ends = line.chars().rev().take_while(|&c| c == '\\').count() % 2 == 1;
        let piece = if ends {
            &line[..line.len() - 1]
        } else {
            line.as_str()
        };
        if joined.len() + piece.len() <= MAX_COMMAND {
            joined.push_str(piece);
        }
        if ends {
            continue;
        }
        let line = std::mem::take(&mut joined);
        if line.is_empty() {
            continue;
        }
        let Some(r) = out.last_mut() else { break };
        command(r, &mut path, start, &line);
    }
    if !joined.is_empty()
        && let Some(r) = out.last_mut()
    {
        command(r, &mut path, start, &joined);
    }
    out.retain(|r| !r.cmds.is_empty() || !r.secrets.is_empty());
    out
}

fn command(raw: &mut Raw, path: &mut String, no: usize, line: &str) {
    const VERBS: [&str; 8] = [
        "add", "set", "remove", "enable", "disable", "move", "unset", "print",
    ];
    let mut w = words(line).into_iter().peekable();
    let mut here = path.clone();
    if w.peek().is_some_and(|x| x.starts_with('/')) {
        let first = w.next().unwrap_or_default();
        // `/ip address add ...` eller `/ip/address/add ...`.
        let mut parts: Vec<String> = first[1..]
            .split('/')
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect();
        while w
            .peek()
            .is_some_and(|x| !VERBS.contains(&x.as_str()) && !x.contains('=') && !x.starts_with('['))
        {
            parts.push(w.next().unwrap_or_default());
        }
        if let Some(at) = parts.iter().position(|p| VERBS.contains(&p.as_str())) {
            let verb = parts.split_off(at);
            here = parts.join(" ");
            let rest: Vec<String> = verb.into_iter().chain(w).collect();
            path.clone_from(&here);
            let mut again = rest.into_iter().peekable();
            finish_command(raw, here, no, &mut again);
            return;
        }
        here = parts.join(" ");
        path.clone_from(&here);
    }
    if w.peek().is_none() {
        return;
    }
    finish_command(raw, here, no, &mut w);
}

fn finish_command(
    raw: &mut Raw,
    path: String,
    no: usize,
    w: &mut std::iter::Peekable<impl Iterator<Item = String>>,
) {
    let mut verb = w.next().unwrap_or_default();
    // Ett värde är inget kommando: visa det aldrig.
    if verb.contains('=') {
        verb.clear();
    }
    if !matches!(verb.as_str(), "add" | "set") {
        // Skript och annat mellan kommandona: bara första ordet visas.
        let verb: String = verb
            .chars()
            .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
            .take(20)
            .collect();
        let verb = if verb.len() < 20 { verb } else { String::new() };
        raw.notes.push((no, format!("/{path} {verb}"), NOT));
        return;
    }
    let mut c = Cmd {
        no,
        path,
        verb,
        ..Default::default()
    };
    for x in w {
        if let Some(inner) = x.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            for part in words(inner) {
                if let Some((k, v)) = part.split_once('=') {
                    c.find.insert(k.to_string(), v.to_string());
                }
            }
        } else if let Some((k, v)) = x.split_once('=') {
            if c.params.len() < MAX_PARAMS {
                c.params.push((k.to_string(), v.to_string()));
            }
        } else if c.words.len() < 4 {
            c.words.push(x);
        }
    }
    keep(raw, c);
}

/// `ether1` blir `ethernet1`, `sfp-sfpplus1` `ethernet-sfpplus1`.
fn physical(default: &str) -> Option<String> {
    for (prefix, full) in [
        ("ether", "ethernet"),
        ("sfp-sfpplus", "ethernet-sfpplus"),
        ("sfpplus", "ethernet-sfpp"),
        ("sfp28-", "ethernet-sfpxxviii-"),
        ("qsfpplus", "ethernet-qsfp"),
        ("qsfp28-", "ethernet-qsfpxxviii-"),
        ("sfp", "ethernet-sfp"),
        ("combo", "ethernet-combo"),
    ] {
        if let Some(n) = default.strip_prefix(prefix) {
            let ok = !n.is_empty()
                && n.len() <= 8
                && n.starts_with(|c: char| c.is_ascii_digit())
                && n.chars().all(|c| c.is_ascii_digit() || c == '-');
            return ok.then(|| format!("{full}{n}"));
        }
    }
    None
}

#[derive(Default)]
struct Iface {
    /// Den gemensamma formen, om gränssnittet går att ha i ritningen.
    canon: Option<String>,
}

#[derive(Default)]
struct Bridge {
    name: String,
    filtering: bool,
    mode: String,
    priority: Option<u16>,
    pvid: u16,
    no: usize,
    /// VLAN där bryggan själv är taggad.
    tagged_self: BTreeSet<u16>,
}

struct Vlan {
    parent: String,
    id: u16,
}

struct State<'a> {
    d: &'a mut Device,
    ifs: BTreeMap<String, Iface>,
    bridge: Option<Bridge>,
    /// Gränssnitt som inte stöds, med sorten.
    unsupported: BTreeMap<String, &'static str>,
    vlans: BTreeMap<String, Vlan>,
    lists: BTreeMap<String, Vec<String>>,
    /// Port för VRRP-gränssnittet.
    vrrps: BTreeMap<String, Cmd>,
    gres: BTreeMap<String, usize>,
}

fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn vids(s: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) else {
            continue;
        };
        if a >= 1 && b <= 4094 && a <= b && out.len() < MAX_VIDS {
            out.extend(a..=b);
        }
    }
    out
}

/// `1d`, `10m`, `00:10:00`, `1w2d`.
fn seconds(s: &str) -> Option<u32> {
    if s.contains(':') {
        return s
            .split(':')
            .try_fold(0u32, |sum, p| sum.checked_mul(60)?.checked_add(p.parse().ok()?));
    }
    let mut total = 0u32;
    let mut n = 0u32;
    for c in s.chars() {
        match c {
            '0'..='9' => n = n.checked_mul(10)?.checked_add(c as u32 - '0' as u32)?,
            _ => {
                let mul = match c {
                    'w' => 604_800,
                    'd' => 86_400,
                    'h' => 3600,
                    'm' => 60,
                    's' => 1,
                    _ => return None,
                };
                total = total.checked_add(n.checked_mul(mul)?)?;
                n = 0;
            }
        }
    }
    total.checked_add(n)
}

impl State<'_> {
    fn skip(&mut self, c: &Cmd, why: impl Into<String>) {
        self.d.note(c.no, &c.text(), why);
    }

    /// Den gemensamma formen för ett gränssnittsnamn, skapad i enheten.
    fn port(&mut self, name: &str) -> Option<String> {
        if let Some(c) = self.ifs.get(name) {
            return c.canon.clone();
        }
        let canon = physical(name)?;
        self.ifs.insert(
            name.to_string(),
            Iface {
                canon: Some(canon.clone()),
            },
        );
        self.d.iface(&canon, name, 0)?;
        Some(canon)
    }

    /// Som [`State::port`] men för adresser och protokoll: också bryggan och
    /// VLAN-gränssnitten. `Err` säger varför det inte går.
    fn l3(&mut self, name: &str) -> Result<String, &'static str> {
        if let Some(kind) = self.unsupported.get(name) {
            return Err(kind);
        }
        if let Some(b) = &self.bridge
            && b.name == name
        {
            let v = b.pvid;
            let canon = format!("vlan{v}");
            let no = b.no;
            let shown = name.to_string();
            self.d.iface(&canon, &shown, no);
            return Ok(canon);
        }
        if let Some(v) = self.vlans.get(name) {
            let (parent, id) = (v.parent.clone(), v.id);
            if let Some(b) = &self.bridge
                && b.name == parent
            {
                if !b.filtering {
                    return Err("VLAN på en brygga kräver vlan-filtering=yes");
                }
                if !b.tagged_self.contains(&id) && b.pvid != id {
                    return Err("bryggan är inte taggad i VLAN:et");
                }
                let canon = format!("vlan{id}");
                self.d.iface(&canon, name, 0);
                return Ok(canon);
            }
            let base = self
                .port(&parent)
                .ok_or("VLAN på ett gränssnitt som inte stöds")?;
            let canon = format!("{base}.{id}");
            if let Some(i) = self.d.iface(&canon, name, 0) {
                i.encap = Some((id, false));
            }
            return Ok(canon);
        }
        if let Some(c) = self.gres.get(name) {
            return Ok(format!("tunnel{c}"));
        }
        let canon = self.port(name).ok_or("okänt gränssnitt")?;
        // En port i en brygga har ingen egen adress.
        if self.d.ifs.iter().any(|i| i.canon == canon && i.switchport) {
            return Err("porten är med i en brygga");
        }
        Ok(canon)
    }

    fn mark(&mut self, canon: &str, routed: bool) {
        if let Some(i) = self.d.ifs.iter_mut().find(|i| i.canon == canon) {
            i.wanted = true;
            i.routed |= routed && !canon.starts_with("vlan");
        }
    }

    fn members(&self, list: &str) -> Vec<String> {
        self.lists.get(list).cloned().unwrap_or_default()
    }

    fn gateway_port(&mut self, gateway: &str) -> Option<String> {
        self.l3(gateway).ok()
    }
}

/// Läser en RouterOS-export. En post per enhet med dess hemligheter.
pub fn parse(file: &str, text: &str) -> Vec<(Device, BTreeMap<&'static str, usize>)> {
    let many = read(text);
    let n = many.len();
    many.into_iter()
        .enumerate()
        .map(|(i, raw)| {
            let mut d = Device::new(file);
            let fallback = if n > 1 {
                format!("{file}-{}", i + 1)
            } else {
                file.to_string()
            };
            for (no, text, why) in &raw.notes {
                d.note(*no, text, *why);
            }
            device(&mut d, &raw.cmds);
            if d.src.name.is_empty() {
                d.src.name = fallback;
                d.assumed
                    .push(format!("{file}: inget /system identity, filens namn används."));
            }
            (d, raw.secrets)
        })
        .collect()
}

fn device(d: &mut Device, cmds: &[Cmd]) {
    let mut st = State {
        d,
        ifs: BTreeMap::new(),
        bridge: None,
        unsupported: BTreeMap::new(),
        vlans: BTreeMap::new(),
        lists: BTreeMap::new(),
        vrrps: BTreeMap::new(),
        gres: BTreeMap::new(),
    };
    define(&mut st, cmds);
    bridge_ports(&mut st, cmds);
    addresses(&mut st, cmds);
    routing(&mut st, cmds);
    services(&mut st, cmds);
    firewall(&mut st, cmds);
    others(&mut st, cmds);
    vrrp(&mut st, cmds);
}

/// Först alla namn: ethernet-portar, bryggor, VLAN, bond, listor och tunnlar.
fn define(st: &mut State, cmds: &[Cmd]) {
    // Portarna får nya namn före allt annat.
    for c in cmds
        .iter()
        .filter(|c| c.path == "interface ethernet" && c.verb == "set")
    {
        let Some(default) = c
            .find
            .get("default-name")
            .cloned()
            .or_else(|| c.words.first().cloned())
        else {
            st.skip(c, NOT);
            continue;
        };
        let Some(canon) = physical(&default) else {
            st.skip(c, "okänd port");
            continue;
        };
        let name = c.get("name").unwrap_or(&default).to_string();
        st.ifs.insert(
            name.clone(),
            Iface {
                canon: Some(canon.clone()),
            },
        );
        let desc: String = c.val("comment").chars().take(80).collect();
        let off = c.off();
        let mtu = c
            .get("mtu")
            .and_then(|m| m.parse().ok())
            .filter(|m| (576..=9216).contains(m));
        if let Some(i) = st.d.iface(&canon, &name, c.no) {
            i.desc = desc;
            i.shutdown = off;
            i.mtu = mtu;
        }
    }
    for c in cmds {
        match c.path.as_str() {
            "interface bridge" if c.verb == "add" => {
                if c.off() {
                    continue;
                }
                let name = c.val("name");
                if st.bridge.is_some() {
                    st.skip(c, "bara en brygga per enhet går att rita");
                    st.unsupported.insert(name, "bryggan går inte att rita");
                    continue;
                }
                st.bridge = Some(Bridge {
                    name,
                    filtering: c.yes("vlan-filtering"),
                    mode: c.get("protocol-mode").unwrap_or("rstp").to_string(),
                    priority: c.get("priority").and_then(|p| {
                        let n = match p.strip_prefix("0x") {
                            Some(h) => u16::from_str_radix(h, 16).ok(),
                            None => p.parse().ok(),
                        };
                        n.filter(|n| n % 4096 == 0 && *n <= 61440)
                    }),
                    pvid: c.get("pvid").and_then(|p| p.parse().ok()).unwrap_or(1),
                    no: c.no,
                    tagged_self: BTreeSet::new(),
                });
            }
            "interface vlan" if c.verb == "add" => {
                if c.off() {
                    continue;
                }
                match (c.get("interface"), c.get("vlan-id").and_then(|v| v.parse().ok())) {
                    (Some(p), Some(id)) if (1..=4094).contains(&id) => {
                        st.vlans.insert(
                            c.val("name"),
                            Vlan {
                                parent: p.to_string(),
                                id,
                            },
                        );
                    }
                    _ => st.skip(c, "gränssnitt eller vlan-id saknas"),
                }
            }
            "interface list member" if c.verb == "add" && !c.off() => {
                st.lists
                    .entry(c.val("list"))
                    .or_default()
                    .push(c.val("interface"));
            }
            "interface vrrp" if c.verb == "add" && !c.off() => {
                st.vrrps.insert(c.val("name"), c.clone());
            }
            "interface gre" if c.verb == "add" && !c.off() => gre(st, c),
            "interface eoip" if c.verb == "add" => {
                st.unsupported.insert(c.val("name"), "EoIP stöds inte");
                st.skip(c, "EoIP stöds inte");
            }
            "interface wireguard" if c.verb == "add" => {
                st.unsupported.insert(c.val("name"), "WireGuard importeras inte");
                st.skip(c, "WireGuard importeras inte: nycklar tas aldrig med");
            }
            "interface pppoe-client"
            | "interface ovpn-client"
            | "interface l2tp-client"
            | "interface sstp-client"
            | "interface pptp-client"
            | "interface ipip"
            | "interface 6to4"
            | "interface vxlan"
            | "interface veth"
            | "interface lte" => {
                if c.verb == "add" {
                    st.unsupported
                        .insert(c.val("name"), "gränssnittstypen stöds inte");
                    st.skip(c, "gränssnittstypen stöds inte");
                }
            }
            p if p.starts_with("interface wireless")
                || p.starts_with("interface wifi")
                || p.starts_with("interface wifiwave2")
                || p.starts_with("caps-man") =>
            {
                if let Some(n) = c.get("name") {
                    st.unsupported.insert(n.to_string(), "trådlöst importeras inte");
                }
                if let Some(n) = c.find.get("default-name") {
                    st.unsupported.insert(n.clone(), "trådlöst importeras inte");
                }
                st.d.note(c.no, &c.brief(), "trådlöst importeras inte");
            }
            _ => {}
        }
    }
    // Bond efter portarna.
    let mut index = 0;
    for c in cmds
        .iter()
        .filter(|c| c.path == "interface bonding" && c.verb == "add")
    {
        if c.off() {
            continue;
        }
        let name = c.val("name");
        let slaves = list(c.get("slaves").unwrap_or_default());
        let mode = c.get("mode").unwrap_or("balance-rr").to_string();
        if !matches!(mode.as_str(), "802.3ad" | "balance-xor" | "active-backup") {
            st.skip(c, "bond-läget stöds inte; kablarna går var för sig");
            st.unsupported.insert(name, "bondet stöds inte");
            continue;
        }
        let canon = format!("port-channel{index}");
        st.ifs.insert(
            name.clone(),
            Iface {
                canon: Some(canon.clone()),
            },
        );
        st.d.iface(&canon, &name, c.no);
        for s in slaves {
            let Some(port) = st.port(&s) else {
                st.skip(c, "okänd port i bondet");
                continue;
            };
            if let Some(i) = st.d.ifs.iter_mut().find(|i| i.canon == port) {
                i.group = Some((index, mode == "balance-xor"));
                i.wanted = true;
            }
            if mode == "active-backup" {
                st.d.src.backup.push(port);
            }
        }
        index += 1;
    }
}

fn gre(st: &mut State, c: &Cmd) {
    let name = c.val("name");
    let n = st.gres.len();
    st.gres.insert(name, n);
    let g = crate::gre::Gre {
        name: format!("tunnel{n}"),
        local: c.val("local-address"),
        remote: c.val("remote-address"),
        mtu: c.get("mtu").and_then(|m| m.parse().ok()).unwrap_or(0),
        ..Default::default()
    };
    st.d.item(c.no, &c.text(), Set::Gre(g));
}

/// Portarna i bryggan och deras VLAN.
fn bridge_ports(st: &mut State, cmds: &[Cmd]) {
    let Some(bridge) = st.bridge.as_ref().map(|b| b.name.clone()) else {
        for c in cmds
            .iter()
            .filter(|c| matches!(c.path.as_str(), "interface bridge port" | "interface bridge vlan"))
        {
            if c.verb == "add" && !c.off() {
                st.skip(c, "bryggan finns inte");
            }
        }
        return;
    };
    let filtering = st.bridge.as_ref().is_some_and(|b| b.filtering);
    // VLAN-medlemskapen.
    let mut tagged: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let mut untagged: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    for c in cmds
        .iter()
        .filter(|c| c.path == "interface bridge vlan" && c.verb == "add")
    {
        if c.off() || c.val("bridge") != bridge {
            continue;
        }
        let ids = vids(c.get("vlan-ids").unwrap_or_default());
        for p in list(c.get("tagged").unwrap_or_default()) {
            if p == bridge {
                if let Some(b) = st.bridge.as_mut() {
                    b.tagged_self.extend(ids.iter().copied());
                }
            } else {
                tagged.entry(p).or_default().extend(ids.iter().copied());
            }
        }
        for p in list(c.get("untagged").unwrap_or_default()) {
            untagged.entry(p).or_default().extend(ids.iter().copied());
        }
    }
    for c in cmds
        .iter()
        .filter(|c| c.path == "interface bridge port" && c.verb == "add")
    {
        if c.off() || c.val("bridge") != bridge {
            continue;
        }
        let name = c.val("interface");
        if let Some(why) = st.unsupported.get(&name).copied() {
            st.skip(c, why);
            continue;
        }
        let Some(canon) = st.port(&name) else {
            st.skip(c, "okänd port");
            continue;
        };
        let pvid: u16 = c.get("pvid").and_then(|p| p.parse().ok()).unwrap_or(1);
        let only_tagged = c.get("frame-types") == Some("admit-only-vlan-tagged");
        let t = tagged.remove(&name).unwrap_or_default();
        let u = untagged.remove(&name).unwrap_or_default();
        if u.iter().any(|&v| v != pvid) {
            st.skip(c, "porten är otaggad i ett annat VLAN än sitt pvid");
        }
        let desc: String = c.val("comment").chars().take(80).collect();
        let Some(i) = st.d.iface(&canon, &name, c.no) else {
            continue;
        };
        i.switchport = true;
        i.wanted = true;
        i.no = c.no;
        if i.desc.is_empty() {
            i.desc = desc;
        }
        if !filtering {
            // Utan VLAN-filtrering går allt rakt igenom.
            i.explicit_access = true;
        } else if t.is_empty() {
            i.explicit_access = true;
            i.access = Some(pvid);
        } else {
            i.trunk = true;
            let mut all: Vec<u16> = t.iter().copied().collect();
            if !only_tagged {
                all.push(pvid);
                i.native = Some(pvid);
            }
            all.sort_unstable();
            all.dedup();
            i.allowed = Some(all);
        }
    }
    for name in tagged.keys().chain(untagged.keys()) {
        if name != &bridge {
            st.d.note(
                0,
                &format!("/interface bridge vlan {name}"),
                "porten är inte med i bryggan",
            );
        }
    }
}

fn addresses(st: &mut State, cmds: &[Cmd]) {
    for c in cmds {
        let v6 = c.path == "ipv6 address";
        if !(c.path == "ip address" || v6) || c.verb != "add" || c.off() {
            continue;
        }
        let name = c.val("interface");
        let addr = c.val("address");
        if st.vrrps.contains_key(&name) {
            continue;
        }
        if c.yes("eui-64") || c.get("from-pool").is_some() {
            st.skip(c, "adresser ur EUI-64 eller en pool stöds inte");
            continue;
        }
        if let Some(&n) = st.gres.get(&name) {
            let tunnel = format!("tunnel{n}");
            for item in &mut st.d.items {
                if let Set::Gre(g) = &mut item.set
                    && g.name == tunnel
                {
                    g.address.clone_from(&addr);
                }
            }
            continue;
        }
        let ip = if v6 {
            cidr6(&addr).map(|a| (None, Some(a)))
        } else {
            cidr4(&addr).map(|a| (Some(a), None))
        };
        let Some((v4, v6a)) = ip else {
            st.skip(c, "adressen måste ha en prefixlängd");
            continue;
        };
        match st.l3(&name) {
            Ok(canon) => {
                st.mark(&canon, true);
                let desc: String = c.val("comment").chars().take(80).collect();
                if let Some(i) = st.d.ifs.iter_mut().find(|i| i.canon == canon) {
                    if let Some(a) = v4 {
                        i.ips.push(a);
                    }
                    i.v6.extend(v6a);
                    if i.desc.is_empty() {
                        i.desc = desc;
                    }
                }
            }
            Err(why) => st.skip(c, why),
        }
    }
    for c in cmds
        .iter()
        .filter(|c| c.path == "ip dhcp-client" && c.verb == "add")
    {
        if c.off() {
            continue;
        }
        match st.l3(&c.val("interface")) {
            Ok(canon) => {
                st.mark(&canon, true);
                if let Some(i) = st.d.ifs.iter_mut().find(|i| i.canon == canon) {
                    i.dhcp = true;
                }
            }
            Err(why) => st.skip(c, why),
        }
    }
    for c in cmds
        .iter()
        .filter(|c| c.path == "ip vrf" && c.verb == "add" && !c.off())
    {
        let vrf = c.val("name");
        st.d.item(c.no, &c.text(), Set::Vrf(vrf.clone()));
        for name in list(c.get("interfaces").unwrap_or_default()) {
            match st.l3(&name) {
                Ok(canon) => {
                    st.mark(&canon, true);
                    if let Some(i) = st.d.ifs.iter_mut().find(|i| i.canon == canon) {
                        i.vrf.clone_from(&vrf);
                    }
                }
                Err(why) => st.skip(c, why),
            }
        }
    }
}

fn routing(st: &mut State, cmds: &[Cmd]) {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for c in cmds {
        if !matches!(c.path.as_str(), "ip route" | "ipv6 route") || c.verb != "add" || c.off() {
            continue;
        }
        let v6 = c.path == "ipv6 route";
        let dst = c
            .get("dst-address")
            .unwrap_or(if v6 { "::/0" } else { "0.0.0.0/0" });
        let dest = if v6 {
            cidr6(dst)
        } else {
            cidr4(dst).map(|a| format!("{}/{}", a.0, a.1))
        };
        let Some(dest) = dest else {
            st.skip(c, "okänt mål");
            continue;
        };
        if c.get("blackhole").is_some()
            || matches!(c.get("type"), Some("blackhole" | "unreachable" | "prohibit"))
        {
            st.skip(c, "svarta hål-rutter stöds inte");
            continue;
        }
        if c.get("check-gateway").is_some() {
            st.skip(c, "check-gateway stöds inte");
            continue;
        }
        let vrf = c
            .get("routing-table")
            .or_else(|| c.get("routing-mark"))
            .filter(|v| *v != "main")
            .unwrap_or_default()
            .to_string();
        let Some(gw) = c.get("gateway") else {
            st.skip(c, "nästa hopp saknas");
            continue;
        };
        let gw = gw.split('%').next().unwrap_or_default();
        let (via, port) = match gw.parse::<IpAddr>() {
            Ok(a) => (Some(a), None),
            Err(_) => (None, st.gateway_port(gw)),
        };
        if via.is_none() && port.is_none() {
            st.skip(c, "flera nästa hopp eller okänt nästa hopp");
            continue;
        }
        if c.get("distance").is_some_and(|d| d != "1") {
            if seen.contains(&(vrf.clone(), dest.clone())) {
                st.skip(c, "reservrutter med högre distance stöds inte");
                continue;
            }
            st.skip(c, "distance stöds inte; rutten importeras utan den");
        }
        if !seen.insert((vrf.clone(), dest.clone())) {
            st.skip(c, "det finns redan en rutt till målet");
            continue;
        }
        st.d.item(c.no, &c.text(), Set::Route { dest, via, port, vrf });
    }
    ospf(st, cmds);
    bgp(st, cmds);
}

/// OSPF i version 6 (`network` och `interface`) och 7 (`interface-template`).
fn ospf(st: &mut State, cmds: &[Cmd]) {
    // Area efter namn.
    let mut areas: BTreeMap<String, String> = BTreeMap::new();
    areas.insert("backbone".into(), "0".into());
    let mut router_id = None;
    let mut originate = false;
    for c in cmds {
        match c.path.as_str() {
            "routing ospf area" if !c.off() => {
                let id = c.val("area-id");
                let id = if id == "0.0.0.0" { "0".into() } else { id };
                let name = c.get("name").map_or_else(|| "backbone".into(), String::from);
                if !id.is_empty() {
                    areas.insert(name, id);
                }
                if c.get("type").is_some_and(|t| t != "default") {
                    st.skip(c, "stub- och NSSA-areor stöds inte");
                }
            }
            "routing ospf instance" if !c.off() => {
                if let Some(id) = c.get("router-id") {
                    match id.parse() {
                        Ok(a) => router_id = Some(a),
                        Err(_) => st.skip(c, "router-id måste vara en adress"),
                    }
                }
                let def = c.get("originate-default").or_else(|| c.get("distribute-default"));
                originate |= def.is_some_and(|d| d != "never");
                if c.get("redistribute").is_some_and(|r| !r.is_empty())
                    || c.get("redistribute-connected").is_some_and(|r| r != "no")
                    || c.get("redistribute-static").is_some_and(|r| r != "no")
                {
                    st.skip(c, "omfördelning till OSPF stöds inte");
                }
            }
            _ => {}
        }
    }
    let area_of = |st: &mut State, c: &Cmd| -> Option<String> {
        let name = c.get("area").unwrap_or("backbone");
        let a = areas.get(name).cloned();
        if a.is_none() {
            st.skip(c, "okänd area");
        }
        a
    };
    // Version 6: inställningar per gränssnitt.
    let mut per_port: BTreeMap<String, (u16, bool, Option<u16>)> = BTreeMap::new();
    for c in cmds
        .iter()
        .filter(|c| c.path == "routing ospf interface" && c.verb == "add")
    {
        if c.off() {
            continue;
        }
        match st.l3(&c.val("interface")) {
            Ok(port) => {
                if c.get("network-type")
                    .is_some_and(|t| t != "broadcast" && t != "default")
                {
                    st.skip(c, "nätverkstypen i OSPF går inte att välja");
                }
                per_port.insert(
                    port,
                    (
                        c.get("cost").and_then(|x| x.parse().ok()).unwrap_or(0),
                        c.yes("passive"),
                        c.get("hello-interval")
                            .and_then(seconds)
                            .and_then(|x| u16::try_from(x).ok()),
                    ),
                );
            }
            Err(why) => st.skip(c, why),
        }
    }
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut any = false;
    let mut add = |st: &mut State, c: &Cmd, port: String, area: &str, cost, passive, hello| {
        if !done.insert(port.clone()) {
            return;
        }
        any = true;
        st.mark(&port, false);
        st.d.item(
            c.no,
            &c.text(),
            Set::OspfIface {
                vrf: String::new(),
                port,
                area: area.to_string(),
                cost,
                passive,
                hello,
            },
        );
    };
    // Portar vars adresser ligger i nätet.
    let ports_in = |st: &State, net: (Ipv4Addr, u8)| -> Vec<String> {
        st.d.ifs
            .iter()
            .filter(|i| i.ips.iter().any(|a| contains(net, a.0)))
            .map(|i| i.canon.clone())
            .collect()
    };
    for c in cmds {
        if c.off() || c.verb != "add" {
            continue;
        }
        match c.path.as_str() {
            "routing ospf network" => {
                let Some(net) = c.get("network").and_then(cidr4) else {
                    st.skip(c, "okänt nät");
                    continue;
                };
                let Some(area) = area_of(st, c) else { continue };
                let ports = ports_in(st, net);
                if ports.is_empty() {
                    st.skip(c, "inget gränssnitt har en adress i nätet");
                }
                for p in ports {
                    let (cost, passive, hello) = per_port.get(&p).copied().unwrap_or_default();
                    add(st, c, p, &area, cost, passive, hello);
                }
            }
            "routing ospf interface-template" => {
                let Some(area) = area_of(st, c) else { continue };
                if c.get("type").is_some_and(|t| t != "broadcast") {
                    st.skip(c, "nätverkstypen i OSPF går inte att välja");
                }
                let cost = c.get("cost").and_then(|x| x.parse().ok()).unwrap_or(0);
                let passive = c.yes("passive") || c.words.iter().any(|w| w == "passive");
                let hello = c
                    .get("hello-interval")
                    .and_then(seconds)
                    .and_then(|x| u16::try_from(x).ok());
                let mut ports = Vec::new();
                for name in list(c.get("interfaces").unwrap_or_default()) {
                    let names = if name == "all" {
                        st.ifs.keys().cloned().collect()
                    } else if st.lists.contains_key(&name) {
                        st.members(&name)
                    } else {
                        vec![name]
                    };
                    for n in names {
                        match st.l3(&n) {
                            Ok(p) => ports.push(p),
                            Err(why) => st.skip(c, why),
                        }
                    }
                }
                for net in list(c.get("networks").unwrap_or_default()) {
                    match cidr4(&net) {
                        Some(n) => ports.extend(ports_in(st, n)),
                        None => st.skip(c, "okänt nät"),
                    }
                }
                if ports.is_empty() {
                    st.skip(c, "inget gränssnitt passar mallen");
                }
                for p in ports {
                    add(st, c, p, &area, cost, passive, hello);
                }
            }
            _ => {}
        }
    }
    if any {
        if let Some(id) = router_id {
            st.d.item(0, "", Set::RouterId(id));
        }
        if originate {
            st.d.item(
                0,
                "/routing ospf",
                Set::Ospf {
                    vrf: String::new(),
                    default_originate: true,
                },
            );
        }
    }
}

fn bgp(st: &mut State, cmds: &[Cmd]) {
    let mut asn: Option<u32> = None;
    let mut router_id = None;
    let mut redistribute: BTreeSet<String> = BTreeSet::new();
    let mut networks_lists: BTreeSet<String> = BTreeSet::new();
    // Mallar och instanser ger standardvärden.
    for c in cmds {
        if matches!(c.path.as_str(), "routing bgp template" | "routing bgp instance") && !c.off() {
            asn = c.get("as").and_then(|a| a.parse().ok()).or(asn);
            router_id = c
                .get("router-id")
                .and_then(|a| a.parse::<Ipv4Addr>().ok())
                .or(router_id);
            for x in list(c.get("output.redistribute").unwrap_or_default()) {
                redistribute.insert(x);
            }
            if c.yes("redistribute-connected") {
                redistribute.insert("connected".into());
            }
            if c.yes("redistribute-ospf") {
                redistribute.insert("ospf".into());
            }
            networks_lists.extend(c.get("output.network").map(String::from));
        }
    }
    let mut started = false;
    let mut neighbors = 0;
    let mut start = |st: &mut State, c: &Cmd, asn: Option<u32>| -> Option<u32> {
        let a = asn.filter(|a| *a > 0);
        if a.is_none() {
            st.skip(c, "det egna AS-numret saknas");
        } else if !started {
            started = true;
            st.d.item(
                c.no,
                &c.text(),
                Set::Bgp {
                    vrf: String::new(),
                    asn: a.unwrap_or_default(),
                },
            );
        }
        a
    };
    for c in cmds {
        if c.off() || c.verb != "add" {
            continue;
        }
        let (addr, remote) = match c.path.as_str() {
            "routing bgp connection" => (c.get("remote.address"), c.get("remote.as")),
            "routing bgp peer" => (c.get("remote-address"), c.get("remote-as")),
            _ => continue,
        };
        let own = c.get("as").and_then(|a| a.parse().ok()).or(asn);
        let Some(own) = start(st, c, own) else { continue };
        router_id = c.get("router-id").and_then(|a| a.parse().ok()).or(router_id);
        let address = addr.and_then(|a| a.split('/').next()?.parse::<IpAddr>().ok());
        let role = c.get("local.role").unwrap_or_default();
        let remote = remote
            .and_then(|a| a.parse().ok())
            .or_else(|| role.starts_with("ibgp").then_some(own));
        let (Some(address), Some(remote_as)) = (address, remote) else {
            st.skip(c, "grannens adress eller AS saknas");
            continue;
        };
        if role.contains("rr") {
            st.skip(c, "route reflector stöds inte");
        }
        if c.get("routing-filter").is_some()
            || c.get("output.filter-chain").is_some()
            || c.get("input.filter").is_some()
            || c.get("in-filter").is_some()
            || c.get("out-filter").is_some()
        {
            st.skip(c, "ruttfilter importeras inte");
        }
        for x in list(c.get("output.redistribute").unwrap_or_default()) {
            redistribute.insert(x);
        }
        networks_lists.extend(c.get("output.network").map(String::from));
        neighbors += 1;
        st.d.item(
            c.no,
            &c.text(),
            Set::BgpNeighbor {
                vrf: String::new(),
                address,
                remote_as,
                next_hop_self: c.get("nexthop-choice") == Some("force-self"),
            },
        );
    }
    // `/routing bgp network` (v6) och adresslistor (v7).
    for c in cmds {
        if c.off() || c.verb != "add" {
            continue;
        }
        let net = match c.path.as_str() {
            "routing bgp network" => c.get("network"),
            "ip firewall address-list" if c.get("list").is_some_and(|l| networks_lists.contains(l)) => {
                c.get("address")
            }
            _ => continue,
        };
        match net.and_then(cidr4) {
            Some(n) if neighbors > 0 => st.d.item(
                c.no,
                &c.text(),
                Set::BgpNetwork {
                    vrf: String::new(),
                    net: format!("{}/{}", n.0, n.1),
                },
            ),
            _ => st.skip(c, "nätet går inte att annonsera"),
        }
    }
    if neighbors > 0 {
        let connected = redistribute.remove("connected");
        let ospf = redistribute.remove("ospf");
        if connected || ospf {
            st.d.item(
                0,
                "/routing bgp",
                Set::BgpRedistribute {
                    vrf: String::new(),
                    connected,
                    ospf,
                },
            );
        }
        for r in redistribute {
            st.d.note(0, "/routing bgp", format!("omfördelning av {r} stöds inte"));
        }
        if let Some(id) = router_id {
            st.d.item(0, "", Set::RouterId(id));
        }
    }
}

/// DHCP-server och -relä.
fn services(st: &mut State, cmds: &[Cmd]) {
    let pools: BTreeMap<String, String> = cmds
        .iter()
        .filter(|c| c.path == "ip pool" && c.verb == "add")
        .map(|c| (c.val("name"), c.val("ranges")))
        .collect();
    let nets: Vec<(&Cmd, (Ipv4Addr, u8))> = cmds
        .iter()
        .filter(|c| c.path == "ip dhcp-server network" && c.verb == "add" && !c.off())
        .filter_map(|c| Some((c, c.get("address").and_then(cidr4)?)))
        .collect();
    for c in cmds
        .iter()
        .filter(|c| c.path == "ip dhcp-server" && c.verb == "add")
    {
        if c.off() {
            continue;
        }
        let port = match st.l3(&c.val("interface")) {
            Ok(p) => p,
            Err(why) => {
                st.skip(c, why);
                continue;
            }
        };
        let Some(ranges) = pools.get(c.get("address-pool").unwrap_or_default()) else {
            st.skip(c, "adresspoolen finns inte");
            continue;
        };
        let parts = list(ranges);
        if parts.len() > 1 {
            st.skip(c, "bara det första adressintervallet importeras");
        }
        let range = parts.first().and_then(|r| {
            let (a, b) = r.split_once('-')?;
            Some((a.parse::<Ipv4Addr>().ok()?, b.parse::<Ipv4Addr>().ok()?))
        });
        let Some((start, end)) = range else {
            st.skip(c, "poolen ska vara ett intervall, t.ex. 10.0.0.10-10.0.0.100");
            continue;
        };
        let net = nets.iter().find(|(_, n)| contains(*n, start)).map(|(c, _)| *c);
        let gateway = net.and_then(|n| n.get("gateway")).and_then(|g| g.parse().ok());
        let dns = net
            .and_then(|n| n.get("dns-server"))
            .map(|d| list(d).iter().filter_map(|x| x.parse().ok()).collect())
            .unwrap_or_default();
        st.mark(&port, false);
        st.d.item(
            c.no,
            &c.text(),
            Set::DhcpServer {
                port,
                start,
                end,
                gateway,
                dns,
                lease_secs: c.get("lease-time").and_then(seconds).unwrap_or(0),
            },
        );
    }
    for c in cmds
        .iter()
        .filter(|c| c.path == "ip dhcp-server lease" && c.verb == "add")
    {
        st.skip(c, "fasta adresser per MAC stöds inte");
    }
    for c in cmds
        .iter()
        .filter(|c| c.path == "ip dhcp-relay" && c.verb == "add")
    {
        if c.off() {
            continue;
        }
        let server = c
            .get("dhcp-server")
            .and_then(|s| s.split(',').next()?.parse().ok());
        match (st.l3(&c.val("interface")), server) {
            (Ok(port), Some(server)) => {
                st.mark(&port, false);
                st.d.item(c.no, &c.text(), Set::Relay { port, server });
            }
            (Err(why), _) => st.skip(c, why),
            _ => st.skip(c, "servern saknas"),
        }
    }
}

/// `add` i NAT och brandväggen.
fn firewall(st: &mut State, cmds: &[Cmd]) {
    let masquerade = nat(st, cmds);
    let rules: Vec<&Cmd> = cmds
        .iter()
        .filter(|c| c.path == "ip firewall filter" && c.verb == "add" && !c.off())
        .collect();
    for c in rules.iter().filter(|c| c.get("chain") != Some("forward")) {
        st.skip(c, "bara kedjan forward går att importera");
    }
    let forward: Vec<&&Cmd> = rules
        .iter()
        .filter(|c| c.get("chain") == Some("forward"))
        .collect();
    if forward.is_empty() {
        return;
    }
    const KNOWN: [&str; 14] = [
        "chain",
        "action",
        "connection-state",
        "connection-nat-state",
        "in-interface",
        "out-interface",
        "in-interface-list",
        "out-interface-list",
        "src-address",
        "dst-address",
        "protocol",
        "dst-port",
        "log",
        "log-prefix",
    ];
    let extra = |c: &Cmd| {
        c.params
            .iter()
            .find(|p| !KNOWN.contains(&p.0.as_str()) && p.0 != "comment")
            .map(|p| p.0.clone())
    };
    let matchers = |c: &Cmd| {
        c.params
            .iter()
            .filter(|p| !["chain", "action", "comment", "log", "log-prefix"].contains(&p.0.as_str()))
            .map(|p| p.0.clone())
            .collect::<Vec<String>>()
    };
    let states = |c: &Cmd| list(c.get("connection-state").unwrap_or_default());
    let is_established = |c: &Cmd| {
        c.get("action") == Some("accept")
            && matchers(c) == ["connection-state"]
            && states(c).contains(&"established".to_string())
            && states(c)
                .iter()
                .all(|s| ["established", "related", "untracked"].contains(&s.as_str()))
    };
    let early = forward.first().is_some_and(|c| is_established(c));
    let mut rest: Vec<&Cmd> = Vec::new();
    for c in &forward {
        if is_established(c) {
            continue;
        }
        if c.get("action") == Some("drop") && states(c) == ["invalid"] && matchers(c) == ["connection-state"]
        {
            st.skip(c, "ogiltiga paket kastas inte särskilt i Nätlabb");
            continue;
        }
        if c.get("action") == Some("fasttrack-connection") {
            st.d.ignored += 1;
            continue;
        }
        rest.push(c);
    }
    // Grundbrandväggen: neka nya förbindelser från WAN som inte är NAT:ade.
    if early && rest.len() == 1 {
        let c = rest[0];
        let wan = c
            .get("in-interface")
            .map(|i| vec![i.to_string()])
            .or_else(|| c.get("in-interface-list").map(|l| st.members(l)))
            .unwrap_or_default();
        let new_only = states(c).is_empty() || states(c) == ["new"];
        if c.get("action") == Some("drop")
            && c.get("connection-nat-state") == Some("!dstnat")
            && new_only
            && extra(c).is_none()
            && wan.len() == 1
            && masquerade
                .as_ref()
                .is_some_and(|m| st.l3(&wan[0]).is_ok_and(|p| &p == m))
        {
            st.d.item(c.no, &c.text(), Set::StdFirewall);
            return;
        }
    }
    let mut out = Vec::new();
    let mut problems: Vec<(&Cmd, String)> = Vec::new();
    let mut zones: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let drops = rest
        .iter()
        .any(|c| matches!(c.get("action"), Some("drop" | "reject")));
    if drops
        && !early
        && let Some(c) = rest.first()
    {
        problems.push((
            c,
            "regeln före nekande måste släppa igenom established,related".into(),
        ));
    }
    for c in &rest {
        let action = match c.get("action").unwrap_or("accept") {
            "accept" => FirewallAction::Allow,
            "drop" => FirewallAction::Deny,
            "reject" => FirewallAction::Reject,
            a => {
                problems.push((c, format!("action={a} stöds inte")));
                continue;
            }
        };
        if let Some(k) = extra(c) {
            problems.push((c, format!("{k} går inte att uttrycka")));
            continue;
        }
        if c.get("connection-state").is_some() || c.get("connection-nat-state").is_some() {
            problems.push((c, "anslutningens läge går inte att uttrycka".into()));
            continue;
        }
        let mut side = |st: &mut State, port: &str, list_key: &str| -> Result<Side, String> {
            if let Some(n) = c.get(port) {
                return st.l3(n).map(Side::Port).map_err(|w| w.to_string());
            }
            let Some(l) = c.get(list_key) else {
                return Ok(Side::Any);
            };
            if l.starts_with('!') {
                return Err("nekade listor går inte att uttrycka".into());
            }
            let ports: Result<Vec<String>, String> = st
                .members(l)
                .iter()
                .map(|m| st.l3(m).map_err(|w| w.to_string()))
                .collect();
            let ports = ports?;
            if ports.is_empty() {
                return Err(format!("listan {l} är tom"));
            }
            zones.insert(l.to_string(), ports);
            Ok(Side::Zone(l.to_string()))
        };
        let in_side = side(st, "in-interface", "in-interface-list");
        let out_side = side(st, "out-interface", "out-interface-list");
        let (in_side, out_side) = match (in_side, out_side) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                problems.push((c, e));
                continue;
            }
        };
        let address = |k: &str| -> Option<String> {
            match c.get(k) {
                None => Some(String::new()),
                Some(a) => cidr4(a)
                    .map(|x| format!("{}/{}", x.0, x.1))
                    .or_else(|| a.parse::<Ipv4Addr>().ok().map(|a| a.to_string())),
            }
        };
        let (Some(source), Some(destination)) = (address("src-address"), address("dst-address")) else {
            problems.push((c, "bara en adress eller ett nät går att uttrycka".into()));
            continue;
        };
        let proto = match c.get("protocol") {
            None => FirewallProto::Any,
            Some("tcp") => FirewallProto::Tcp,
            Some("udp") => FirewallProto::Udp,
            Some("icmp") => FirewallProto::Icmp,
            Some(p) => {
                problems.push((c, format!("protocol={p} stöds inte")));
                continue;
            }
        };
        let port = match c.get("dst-port") {
            None => 0,
            Some(p) => match p.parse() {
                Ok(p) if matches!(proto, FirewallProto::Tcp | FirewallProto::Udp) => p,
                _ => {
                    problems.push((c, "bara en port med tcp eller udp går att uttrycka".into()));
                    continue;
                }
            },
        };
        out.push((
            c.no,
            c.text(),
            Rule {
                in_side,
                out_side,
                source,
                destination,
                proto,
                port,
                action,
                log: c.yes("log"),
            },
        ));
    }
    if !problems.is_empty() {
        for (c, why) in problems {
            st.skip(c, why);
        }
        st.d.note(
            0,
            "/ip firewall filter",
            "kedjan forward importerades inte alls: den går inte att uttrycka exakt",
        );
        return;
    }
    if out.is_empty() {
        return;
    }
    // Det ingen regel matchar släpps igenom, som i RouterOS.
    let all: Vec<String> =
        st.d.ifs
            .iter()
            .filter(|i| !i.switchport && (i.addressed() || i.wanted))
            .map(|i| i.canon.clone())
            .collect();
    st.d.item(
        0,
        "/ip firewall filter",
        Set::Zone {
            name: "alla".into(),
            ports: all,
            policy: FirewallAction::Allow,
        },
    );
    for (name, ports) in zones {
        st.d.item(
            0,
            "/ip firewall filter",
            Set::Zone {
                name,
                ports,
                policy: FirewallAction::Allow,
            },
        );
    }
    for (no, text, r) in out {
        st.d.item(no, &text, Set::Rule(r));
    }
}

/// NAT-reglerna. Ger porten som maskeras.
fn nat(st: &mut State, cmds: &[Cmd]) -> Option<String> {
    let mut wan = None;
    let mut sources: Sources = BTreeMap::new();
    let out_port = |st: &mut State, c: &Cmd, port: &str, list_key: &str| -> Option<String> {
        let names = match (c.get(port), c.get(list_key)) {
            (Some(n), _) => vec![n.to_string()],
            (None, Some(l)) => st.members(l),
            _ => Vec::new(),
        };
        match names.as_slice() {
            [n] => st.l3(n).ok(),
            _ => None,
        }
    };
    let rules: Vec<&Cmd> = cmds
        .iter()
        .filter(|c| c.path == "ip firewall nat" && c.verb == "add" && !c.off())
        .collect();
    for c in &rules {
        let known = |extra: &[&str]| {
            c.params.iter().all(|p| {
                ["chain", "action", "comment", "log", "log-prefix"].contains(&p.0.as_str())
                    || extra.contains(&p.0.as_str())
            })
        };
        if let (Some("srcnat"), Some("masquerade")) = (c.get("chain"), c.get("action")) {
            if !known(&["out-interface", "out-interface-list", "src-address"]) {
                st.skip(c, "regeln har villkor som inte går att uttrycka");
                continue;
            }
            let Some(port) = out_port(st, c, "out-interface", "out-interface-list") else {
                st.skip(c, "maskering kräver ett enda utgående gränssnitt");
                continue;
            };
            let source = match c.get("src-address") {
                None => None,
                Some(a) => match cidr4(a).or_else(|| a.parse().ok().map(|a| (a, 32))) {
                    Some(a) => Some(a),
                    None => {
                        st.skip(c, "okänd källadress");
                        continue;
                    }
                },
            };
            wan = Some(port.clone());
            st.mark(&port, true);
            let e = sources
                .entry(port)
                .or_insert_with(|| (c.no, c.text(), Vec::new(), false));
            match source {
                Some(s) => e.2.push(s),
                None => e.3 = true,
            }
        }
    }
    for c in &rules {
        let (chain, action) = (c.get("chain"), c.get("action"));
        if (chain, action) == (Some("srcnat"), Some("masquerade")) {
            continue;
        }
        if (chain, action) != (Some("dstnat"), Some("dst-nat")) {
            st.skip(c, "bara masquerade och dst-nat stöds");
            continue;
        }
        let allowed = [
            "chain",
            "action",
            "comment",
            "log",
            "log-prefix",
            "in-interface",
            "in-interface-list",
            "dst-address",
            "protocol",
            "dst-port",
            "to-addresses",
            "to-ports",
        ];
        if c.params.iter().any(|p| !allowed.contains(&p.0.as_str())) {
            st.skip(c, "regeln har villkor som inte går att uttrycka");
            continue;
        }
        let proto = match c.get("protocol") {
            Some("tcp") => ForwardProto::Tcp,
            Some("udp") => ForwardProto::Udp,
            _ => {
                st.skip(c, "bara tcp eller udp");
                continue;
            }
        };
        let external: Option<u16> = c.get("dst-port").and_then(|p| p.parse().ok());
        let to = c.get("to-addresses").and_then(|a| a.parse::<Ipv4Addr>().ok());
        let (Some(external), Some(to)) = (external, to) else {
            st.skip(c, "en port och en adress krävs");
            continue;
        };
        let internal = c.get("to-ports").and_then(|p| p.parse().ok()).unwrap_or(external);
        let port = out_port(st, c, "in-interface", "in-interface-list").or_else(|| {
            let a: Ipv4Addr = c.get("dst-address")?.split('/').next()?.parse().ok()?;
            st.d.ifs
                .iter()
                .find(|i| i.ips.iter().any(|x| x.0 == a))
                .map(|i| i.canon.clone())
        });
        let Some(port) = port else {
            st.skip(c, "det går inte att se vilket gränssnitt regeln gäller");
            continue;
        };
        if wan.as_ref().is_some_and(|w| w != &port) {
            st.skip(c, "vidarebefordran gäller bara porten som maskeras");
            continue;
        }
        st.mark(&port, true);
        st.d.item(
            c.no,
            &c.text(),
            Set::Forward {
                port,
                proto,
                external,
                to: to.to_string(),
                internal,
            },
        );
    }
    for (port, (no, text, nets, any)) in sources {
        st.d.item(
            no,
            &text,
            Set::NatOut {
                port,
                sources: if any { Vec::new() } else { nets },
            },
        );
    }
    wan
}

/// Namn, tider, loggar och allt annat.
fn others(st: &mut State, cmds: &[Cmd]) {
    for c in cmds {
        match c.path.as_str() {
            "system identity" => {
                if let Some(n) = c.get("name") {
                    st.d.src.name = n.to_string();
                }
            }
            "ip dns" => {
                for a in list(c.get("servers").unwrap_or_default()) {
                    match a.parse() {
                        Ok(a) => st.d.item(c.no, &c.text(), Set::Nameserver(a)),
                        Err(_) => st.skip(c, "okänd adress"),
                    }
                }
            }
            "system ntp client" | "system ntp client servers" => {
                if c.path == "system ntp client" && c.get("enabled") == Some("no") {
                    continue;
                }
                let mut hosts = list(c.get("servers").unwrap_or_default());
                hosts.extend(list(c.get("server-dns-names").unwrap_or_default()));
                hosts.extend(c.get("primary-ntp").map(String::from));
                hosts.extend(c.get("secondary-ntp").map(String::from));
                hosts.extend(c.get("address").map(String::from));
                for h in hosts {
                    match h.parse::<Ipv4Addr>() {
                        Ok(a) if !a.is_unspecified() => st.d.item(c.no, &c.text(), Set::Ntp(a)),
                        Ok(_) => {}
                        Err(_) => st.skip(c, "bara IPv4-adresser"),
                    }
                }
            }
            "system logging action" => {
                if let Some(a) = c.get("remote") {
                    match a.parse() {
                        Ok(a) => st.d.item(c.no, &c.text(), Set::Syslog(a)),
                        Err(_) => st.skip(c, "bara IPv4-adresser"),
                    }
                }
            }
            "interface bridge msti" => st.skip(c, "MSTI importeras inte"),
            "ip firewall mangle"
            | "ip firewall raw"
            | "routing filter rule"
            | "routing filter"
            | "ip firewall service-port" => st.skip(c, NOT),
            "ipv6 firewall filter" | "ipv6 firewall nat" => st.skip(c, "IPv6-brandväggen importeras inte"),
            "ipv6 nd" | "ipv6 nd prefix" | "ipv6 dhcp-server" | "ipv6 dhcp-client" => {
                st.skip(c, "router advertisements och DHCPv6 importeras inte")
            }
            "snmp" => {
                if c.yes("enabled") {
                    st.skip(c, "SNMP sätts upp i Nätlabbs inspektor");
                }
            }
            // Hanterade ovan.
            "interface ethernet"
            | "interface bridge"
            | "interface bridge port"
            | "interface bridge vlan"
            | "interface vlan"
            | "interface list"
            | "interface list member"
            | "interface vrrp"
            | "interface gre"
            | "interface eoip"
            | "interface wireguard"
            | "interface bonding"
            | "ip address"
            | "ipv6 address"
            | "ip dhcp-client"
            | "ip vrf"
            | "ip route"
            | "ipv6 route"
            | "ip pool"
            | "ip dhcp-server"
            | "ip dhcp-server network"
            | "ip dhcp-server lease"
            | "ip dhcp-relay"
            | "ip firewall filter"
            | "ip firewall nat"
            | "ip firewall address-list"
            | "routing ospf area"
            | "routing ospf instance"
            | "routing ospf interface"
            | "routing ospf network"
            | "routing ospf interface-template"
            | "routing bgp template"
            | "routing bgp instance"
            | "routing bgp connection"
            | "routing bgp peer"
            | "routing bgp network" => {}
            p if p.starts_with("interface wireless")
                || p.starts_with("interface wifi")
                || p.starts_with("caps-man")
                || p.starts_with("interface pppoe")
                || p.ends_with("-client") && p.starts_with("interface ")
                || matches!(
                    p,
                    "interface ipip"
                        | "interface 6to4"
                        | "interface vxlan"
                        | "interface veth"
                        | "interface lte"
                ) => {}
            p if [
                "ip service",
                "ip neighbor discovery-settings",
                "tool ",
                "user",
                "system clock",
                "system note",
                "ip ssh",
                "interface bridge settings",
                "system package",
                "system routerboard",
                "ip settings",
                "ipv6 settings",
                "system logging",
                "interface detect-internet",
                "port",
                "system leds",
                "ip cloud",
                "system health",
                "ip smb",
                "disk",
                "certificate",
            ]
            .iter()
            .any(|x| {
                p == *x || p.starts_with(&format!("{x} ")) || (x.ends_with(' ') && p.starts_with(x))
            }) =>
            {
                st.d.ignored += 1;
            }
            _ => st.d.note(c.no, &c.brief(), NOT),
        }
    }
    if let Some(b) = &st.bridge {
        let on = b.mode != "none";
        let rstp = matches!(b.mode.as_str(), "rstp" | "mstp");
        let (priority, no, mode) = (b.priority, b.no, b.mode.clone());
        st.d.item(no, "/interface bridge", Set::Stp { on, rstp, priority });
        if mode == "mstp" {
            st.d.note(
                no,
                "/interface bridge protocol-mode=mstp",
                "MSTP-instanserna importeras inte",
            );
        }
    }
}

fn vrrp(st: &mut State, cmds: &[Cmd]) {
    let all: Vec<(String, Cmd)> = st.vrrps.clone().into_iter().collect();
    for (name, c) in all {
        let base = match st.l3(&c.val("interface")) {
            Ok(p) => p,
            Err(why) => {
                st.skip(&c, why);
                continue;
            }
        };
        let vips: Vec<IpAddr> = cmds
            .iter()
            .filter(|a| {
                matches!(a.path.as_str(), "ip address" | "ipv6 address")
                    && a.verb == "add"
                    && !a.off()
                    && a.get("interface") == Some(&name)
            })
            .filter_map(|a| a.get("address")?.split('/').next()?.parse().ok())
            .collect();
        let Some(&vip) = vips.first() else {
            st.skip(&c, "gruppen saknar virtuell adress");
            continue;
        };
        if vips.len() > 1 {
            st.skip(&c, "bara den första virtuella adressen importeras");
        }
        let vrid = c.get("vrid").and_then(|v| v.parse().ok()).unwrap_or(1);
        let interval = c.get("interval").and_then(seconds).unwrap_or(1);
        st.mark(&base, false);
        st.d.item(
            c.no,
            &c.text(),
            Set::Vrrp {
                port: base,
                vrid,
                priority: c.get("priority").and_then(|p| p.parse().ok()).unwrap_or(100),
                vip,
                preempt: c.get("preemption-mode") != Some("no"),
                advert: if interval > 1 {
                    u8::try_from(interval).unwrap_or(0)
                } else {
                    0
                },
                track: None,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fortsattningsrader_citat_och_find() {
        let text = "# 2025-01-01 by RouterOS 7.16\n/interface ethernet\nset [ find default-name=ether1 ] comment=\"till \\\"R1\\\" nu\" \\\n    name=wan\n/ip address add address=10.0.0.1/24 interface=wan\n";
        let raw = read(text);
        assert_eq!(raw.len(), 1);
        let c = &raw[0].cmds[0];
        assert_eq!(c.path, "interface ethernet");
        assert_eq!(c.find.get("default-name").map(String::as_str), Some("ether1"));
        assert_eq!(c.get("comment"), Some("till \"R1\" nu"));
        assert_eq!(c.get("name"), Some("wan"));
        assert_eq!(c.no, 3);
        assert_eq!(raw[0].cmds[1].path, "ip address");
        assert_eq!(raw[0].cmds[1].get("interface"), Some("wan"));
    }

    #[test]
    fn hemliga_parametrar_kastas() {
        let text = "/snmp community add name=HEMLIG1 addresses=0.0.0.0/0\n/ppp secret add name=anna password=HEMLIG2\n/ip ipsec identity add secret=HEMLIG3\n/interface wireguard add private-key=\"HEMLIG4=\" name=wg0\n/system script add name=s source=\"/x password=HEMLIG5\"\n/interface wifi security add wpa2-pre-shared-key=HEMLIG6 passphrase=HEMLIG7\n/tool fetch add url=ftp://u:HEMLIG8@10.0.0.1/x\n";
        let raw = read(text);
        let all = format!("{:?}", raw.iter().map(|r| &r.cmds).collect::<Vec<_>>());
        assert!(!all.contains("HEMLIG"), "{all}");
        assert!(
            raw[0].secrets.values().sum::<usize>() >= 7,
            "{:?}",
            raw[0].secrets
        );
    }

    #[test]
    fn tider() {
        for (t, s) in [
            ("1d", 86400),
            ("10m", 600),
            ("00:10:00", 600),
            ("1w1h", 608_400),
            ("30", 30),
        ] {
            assert_eq!(seconds(t), Some(s), "{t}");
        }
        assert_eq!(seconds("x"), None);
        assert_eq!(seconds("99999999999d"), None);
    }
}
