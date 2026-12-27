//! RPKI: ursprungskontroll av BGP-rutter mot en egen RPKI-server i labbet.
//!
//! - **Servern** är en tjänst (`ServiceKind::Rpki`) som kör `stayrtr` i nodens
//!   namnrymd. Den läser en JSON-fil som skapas ur listan med ROA:er i ritningen
//!   och svarar routrarna över RTR (TCP, port 8282). Inget hämtas utifrån.
//! - **Routern** väljer i sin BGP vilka servrar den frågar och vad den gör med
//!   svaret ([`Mode`]). FRR laddar modulen `rpki` (`frr-rpki-rtrlib`).
//! - **Ritningens modell** ([`validate`]) räknar giltig, ogiltig eller okänd på
//!   samma sätt, så att vägspårningen och paketanimationen visar detsamma.
//!
//! Kontrollen gäller grannar i andra AS (eBGP), IPv4 och IPv6 unicast i den
//! vanliga tabellen. iBGP, VRF, VPNv4 och EVPN kontrolleras inte.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::bgppol::{self, Rule};
use crate::frr;
use crate::model::{Node, Service, ServiceKind, Topology};

/// Porten för RTR när tjänsten inte anger någon.
pub const DEFAULT_PORT: u16 = 8282;
/// Filen med FRR:s modul för RPKI (paketet `frr-rpki-rtrlib`).
pub const MODULE: &str = "bgpd_rpki.so";
/// `$0` i skriptet som skriver ROA-filen.
pub const SETUP_NAME: &str = "natlabb-rpki";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-rpki-start";
/// Kommentarerna runt det i `bgpd.conf` som kräver FRR:s modul `rpki`. Saknas
/// modulen tar startskriptet bort allt mellan dem.
const BEGIN: &str = "! rpki-start\n";
const END: &str = "! rpki-slut\n";

/// En ROA: vilket AS som får annonsera nätet, och hur små delar av det.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Roa {
    /// T.ex. `203.0.113.0/24` eller `fd00:1::/48`.
    pub prefix: String,
    /// Längsta prefixet som får annonseras. 0 = samma längd som `prefix`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_length: u8,
    #[serde(default)]
    pub asn: u32,
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

/// Vad en router gör med det RPKI säger.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Ingen kontroll.
    #[default]
    Off,
    /// Rutterna märks som giltiga, ogiltiga eller okända, men inget ändras.
    Mark,
    /// Ogiltiga rutter tas inte emot.
    Reject,
    /// Giltiga rutter får local preference 200 och ogiltiga 50.
    Prefer,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::Off, Mode::Mark, Mode::Reject, Mode::Prefer];

    pub fn label(self) -> &'static str {
        match self {
            Mode::Off => "ingen kontroll",
            Mode::Mark => "bara markera",
            Mode::Reject => "neka ogiltiga",
            Mode::Prefer => "föredra giltiga",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Mark => "mark",
            Mode::Reject => "reject",
            Mode::Prefer => "prefer",
        }
    }

    pub fn from_key(s: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.key() == s.trim())
    }
}

/// Local preference med [`Mode::Prefer`].
pub const PREF_VALID: u32 = 200;
pub const PREF_INVALID: u32 = 50;

/// Routerns inställningar, i `frr::Bgp`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Client {
    #[serde(default)]
    pub mode: Mode,
    /// RPKI-servrarna i turordning: namnet på noden eller en IPv4-adress.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<String>,
}

impl Client {
    pub fn is_default(&self) -> bool {
        self == &Client::default()
    }

    /// Kontrollerar routern något?
    pub fn on(&self) -> bool {
        self.mode != Mode::Off
    }
}

/// Resultatet för en rutt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Valid,
    Invalid,
    NotFound,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Valid => "giltig",
            State::Invalid => "ogiltig",
            State::NotFound => "okänd",
        }
    }
}

/// En ROA som går att använda: nätet (utan värdbitar), längden och maxlängden.
pub fn parsed(r: &Roa) -> Option<(IpAddr, u8, u8)> {
    let (net, len): (IpAddr, u8) = frr::prefix_of(&r.prefix)
        .map(|(a, l)| (a.into(), l))
        .or_else(|| frr::prefix6_of(&r.prefix).map(|(a, l)| (a.into(), l)))?;
    let max = if r.max_length == 0 { len } else { r.max_length };
    let top = if net.is_ipv6() { 128 } else { 32 };
    (max >= len && max <= top && r.asn > 0).then_some((crate::routing::masked(net, len), len, max))
}

/// Ursprungskontrollen (RFC 6811): okänd om ingen ROA täcker nätet, giltig om
/// någon täckande ROA har rätt AS och tillåter längden, annars ogiltig.
pub fn validate(roas: &[Roa], net: IpAddr, len: u8, origin: u32) -> State {
    let mut state = State::NotFound;
    for r in roas {
        let Some((roa, roa_len, max)) = parsed(r) else {
            continue;
        };
        if roa.is_ipv6() != net.is_ipv6() || len < roa_len || crate::routing::masked(net, roa_len) != roa {
            continue;
        }
        if r.asn == origin && len <= max {
            return State::Valid;
        }
        state = State::Invalid;
    }
    state
}

/// Är `s` en RPKI-server?
pub fn is_server(s: &Service) -> bool {
    s.kind == ServiceKind::Rpki
}

/// Nodens RPKI-server.
pub fn server_of(n: &Node) -> Option<&Service> {
    n.ns.services.iter().find(|s| is_server(s))
}

/// Alla nodens ROA:er som går att använda (utan dubbletter).
pub fn roas_of(s: &Service) -> Vec<&Roa> {
    let mut out: Vec<&Roa> = Vec::new();
    for r in &s.roas {
        if parsed(r).is_some() && !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

/// Filen som `stayrtr` läser.
pub fn json(s: &Service) -> String {
    let roas: Vec<serde_json::Value> = roas_of(s)
        .into_iter()
        .filter_map(|r| {
            let (net, len, max) = parsed(r)?;
            Some(serde_json::json!({
                "prefix": format!("{net}/{len}"),
                "maxLength": max,
                "asn": r.asn,
            }))
        })
        .collect();
    serde_json::json!({ "roas": roas }).to_string()
}

/// Skriptet som skriver ROA-filen och ber en körande server läsa om den.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver RPKI-serverns ROA-fil.
set -e
# Servern kör som nobody: den ska nå och läsa filen men inte kunna skriva den.
umask 022
d="$1"
mkdir -p "$d"
printf '%s' "$2" | base64 -d > "$d/roas.new"
mv "$d/roas.new" "$d/roas.json"
if [ -f "$d/service.pid" ]; then pkill -HUP -F "$d/service.pid" stayrtr || true; fi
"#
}

/// Skriptet som startar `stayrtr`: `$1` är katalogen och `$2` porten. Körs i
/// nodens namnrymd. Mätportarna är avstängda och filen läses bara härifrån.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar RPKI-servern (stayrtr).
d="$1"
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
rm -f "$d/service.pid"
if ! command -v stayrtr >/dev/null 2>&1; then
    echo "Nätlabb: stayrtr är inte installerat, RPKI-servern startas inte" | tee -a "$d/error.log" >&2
    exit 0
fi
setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs stayrtr -bind ":$2" -cache "$d/roas.json" -checktime=false -metrics.addr "" -disable.aspa -disable.bgpsec -refresh 3600 -rtr.refresh 60 -rtr.retry 5 -rtr.expire 600 </dev/null >>"$d/error.log" 2>&1 &
p=$!
echo "$p" > "$d/service.pid"
sleep 0.3
if ! kill -0 "$p" 2>/dev/null; then
    cat "$d/error.log" >&2
    echo "Nätlabb: stayrtr startade inte" >&2
    exit 1
fi
"#
}

/// argv som skriver ROA-filen för tjänst `index` på `n`.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        crate::services::paths(&n.name, index).dir,
        crate::services::base64(&json(&n.ns.services[index])),
    ]
}

/// argv (utan `ip netns exec`) som startar servern. Tom om noden är datorn
/// själv: servern får aldrig lyssna på datorns egna nät.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    if n.netns().is_none() {
        return Vec::new();
    }
    vec![
        "sh".into(),
        "-c".into(),
        start_script().into(),
        START_NAME.into(),
        crate::services::paths(&n.name, index).dir,
        crate::services::port(&n.ns.services[index]).to_string(),
    ]
}

/// Finns FRR:s modul för RPKI på datorn? Startskriptet letar på samma ställen.
pub fn module_installed() -> bool {
    let multiarch = format!("/usr/lib/{}-linux-gnu/frr/modules", std::env::consts::ARCH);
    [
        multiarch.as_str(),
        "/usr/lib/frr/modules",
        "/usr/libexec/frr/modules",
    ]
    .iter()
    .any(|d| std::path::Path::new(d).join(MODULE).is_file())
}

/// Nodens IPv4-adresser med prefixlängd, på kablarnas gränssnitt och VLAN.
fn addresses(t: &Topology, n: &Node) -> Vec<(Ipv4Addr, u8)> {
    t.links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .flat_map(|(me, _)| {
            me.iface
                .addrs
                .iter()
                .chain(me.iface.vlans.iter().flat_map(|s| s.addrs.iter()))
        })
        .filter_map(|x| {
            let (ip, len) = x.trim().split_once('/')?;
            Some((ip.parse().ok()?, len.parse().ok().filter(|l| *l <= 32)?))
        })
        .collect()
}

/// Adressen och porten som `router` når servern `name` på. En adress används
/// som den är. En nod ger adressen på ett nät som routern sitter i, annars
/// nodens första adress.
pub fn server_address(t: &Topology, router: &Node, name: &str) -> Option<(Ipv4Addr, u16)> {
    let name = name.trim();
    if let Ok(a) = name.parse::<Ipv4Addr>() {
        let port = t
            .nodes
            .iter()
            .filter(|n| addresses(t, n).iter().any(|x| x.0 == a))
            .find_map(server_of)
            .map_or(DEFAULT_PORT, crate::services::port);
        return Some((a, port));
    }
    let server = t.nodes.iter().find(|n| n.name == name)?;
    let port = crate::services::port(server_of(server)?);
    let mine = addresses(t, router);
    let direct = addresses(t, server).into_iter().find(|(a, _)| {
        mine.iter().any(|(m, len)| {
            crate::routing::masked(IpAddr::V4(*a), *len) == crate::routing::masked(IpAddr::V4(*m), *len)
        })
    });
    let address = match direct {
        Some((a, _)) => a,
        None => crate::services::node_addr(t, server)?.parse().ok()?,
    };
    Some((address, port))
}

/// Det globala `rpki`-blocket i `bgpd.conf`, eller tomt.
pub fn global_config(t: &Topology, n: &Node, c: &Client) -> String {
    if !c.on() {
        return String::new();
    }
    let servers: Vec<String> = c
        .servers
        .iter()
        .filter_map(|s| server_address(t, n, s))
        .enumerate()
        .map(|(i, (a, port))| format!(" rpki cache {a} {port} preference {}\n", i + 1))
        .collect();
    if servers.is_empty() {
        return String::new();
    }
    format!(
        "{BEGIN}rpki\n rpki polling_period 10\n rpki retry_interval 5\n{}exit\n{END}",
        servers.concat()
    )
}

/// `bgpd.conf` utan det som kräver FRR:s modul (för exporten).
pub fn strip(conf: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in conf.split_inclusive('\n') {
        match line {
            BEGIN => inside = true,
            END => inside = false,
            _ if !inside => out.push_str(line),
            _ => {}
        }
    }
    out
}

/// Route-mapen för det som tas emot av en eBGP-granne, med RPKI-kontrollen
/// inlagd före användarens regler. Ordningen är:
///
/// 1. `neka ogiltiga`: post 1 nekar ogiltiga, sedan reglerna.
/// 2. `föredra giltiga`: före varje tillåtande regel står samma regel för
///    giltiga och för ogiltiga rutter, med local preference 200 och 50. En
///    local preference i regeln går före.
pub fn inbound_config(name: &str, rules: &[Rule], v6: bool, asn: u32, mode: Mode) -> String {
    let plain = bgppol::config(name, rules, v6, asn);
    match mode {
        Mode::Off | Mode::Mark => plain,
        Mode::Reject => {
            let rest = if rules.is_empty() {
                format!("route-map {name} permit 10\nexit\n")
            } else {
                plain
            };
            format!("{BEGIN}route-map {name} deny 1\n match rpki invalid\nexit\n{END}{rest}")
        }
        Mode::Prefer => {
            let with = |match_as: &str, pref: u32, rules: &[Rule]| -> String {
                let extra: Vec<Rule> = rules
                    .iter()
                    .map(|r| {
                        let mut r = r.clone();
                        r.local_pref = r.local_pref.or(Some(pref));
                        r
                    })
                    .collect();
                // Samma regler igen: listorna får samma namn och är redan
                // skrivna, så bara route-mapens poster tas med.
                let text = bgppol::config(name, &extra, v6, asn);
                let offset = if match_as == "valid" { 2 } else { 1 };
                let mut out = String::new();
                for block in text.split("exit\n") {
                    let Some(at) = block.find("route-map ") else {
                        continue;
                    };
                    let mut lines = block[at..].lines();
                    let Some(head) = lines.next() else { continue };
                    let Some((start, seq)) = head.rsplit_once(' ') else {
                        continue;
                    };
                    let Ok(seq) = seq.parse::<u32>() else { continue };
                    if !start.ends_with(" permit") {
                        continue;
                    }
                    out.push_str(&format!("{start} {}\n match rpki {match_as}\n", seq - offset));
                    for line in lines {
                        out.push_str(line);
                        out.push('\n');
                    }
                    out.push_str("exit\n");
                }
                out
            };
            if rules.is_empty() {
                format!(
                    "{BEGIN}route-map {name} permit 8\n match rpki valid\n set local-preference {PREF_VALID}\nexit\n\
                     route-map {name} permit 9\n match rpki invalid\n set local-preference {PREF_INVALID}\nexit\n{END}\
                     route-map {name} permit 10\nexit\n"
                )
            } else {
                format!(
                    "{plain}{BEGIN}{}{}{END}",
                    with("valid", PREF_VALID, rules),
                    with("invalid", PREF_INVALID, rules)
                )
            }
        }
    }
}

/// Samma ordning i ritningens modell: kör reglerna på en rutt från en
/// eBGP-granne. `false` = rutten tas inte emot.
pub fn apply(
    mode: Mode,
    state: State,
    rules: &[Rule],
    asn: u32,
    (net, len): (IpAddr, u8),
    a: &mut bgppol::Attrs,
) -> bool {
    match (mode, state) {
        (Mode::Reject, State::Invalid) => return false,
        (Mode::Prefer, State::Valid) => a.local_pref = PREF_VALID,
        (Mode::Prefer, State::Invalid) => a.local_pref = PREF_INVALID,
        _ => {}
    }
    bgppol::apply(rules, asn, net, len, a)
}

/// Förslag till ROA:er ur ritningens BGP-routrar: varje annonserat nät får en
/// ROA för det egna AS:et. Ett nät som ligger inom (eller är samma som) ett nät
/// ett annat AS annonserar lämnas utanför, för det kan vara fel annonsering.
/// Andra ledet är det som lämnades utanför, med förklaring.
pub fn suggest(t: &Topology) -> (Vec<Roa>, Vec<String>) {
    let mut nets: Vec<(IpAddr, u8, u32, &str)> = Vec::new();
    for n in &t.nodes {
        for b in crate::vrf::bgp_instances(n).filter(|b| b.asn > 0) {
            for s in &b.networks {
                let p: Option<(IpAddr, u8)> = frr::prefix_of(s)
                    .map(|(a, l)| (a.into(), l))
                    .or_else(|| frr::prefix6_of(s).map(|(a, l)| (a.into(), l)));
                if let Some((net, len)) = p {
                    nets.push((net, len, b.asn, &n.name));
                }
            }
        }
    }
    let mut out: Vec<Roa> = Vec::new();
    let mut skipped = Vec::new();
    for &(net, len, asn, name) in &nets {
        let other = nets.iter().find(|&&(n2, l2, a2, _)| {
            a2 != asn && n2.is_ipv6() == net.is_ipv6() && l2 <= len && crate::routing::masked(net, l2) == n2
        });
        if let Some(&(n2, l2, a2, _)) = other {
            skipped.push(format!(
                "{net}/{len} från {name} (AS {asn}) ligger inom {n2}/{l2} som AS {a2} annonserar"
            ));
            continue;
        }
        let roa = Roa {
            prefix: format!("{net}/{len}"),
            max_length: 0,
            asn,
        };
        if !out.contains(&roa) {
            out.push(roa);
        }
    }
    (out, skipped)
}

/// Fel i ritningen, till `validate`.
pub fn problems(t: &Topology, n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    for s in n.ns.services.iter().filter(|s| is_server(s)) {
        if n.netns().is_none() {
            out.push(format!(
                "{} är datorn själv. RPKI-servern startas bara inne i labbet.",
                n.name
            ));
        }
        for r in &s.roas {
            if parsed(r).is_none() {
                out.push(format!(
                    "ROA:n {} för AS {} i {} går inte att använda: skriv ett nät, ett AS-nummer och en maxlängd som inte är kortare än nätets.",
                    r.prefix.trim(),
                    r.asn,
                    n.name
                ));
            }
        }
        if roas_of(s).is_empty() {
            out.push(format!(
                "RPKI-servern i {} har inga ROA:er, så alla rutter blir okända.",
                n.name
            ));
        }
    }
    for v in &n.ns.routing.vrfs {
        if v.bgp.as_ref().is_some_and(|b| b.rpki.on()) {
            out.push(format!(
                "{}: RPKI i VRF {} används inte, bara i den vanliga BGP:n.",
                n.name, v.vrf
            ));
        }
    }
    let Some(b) = n.ns.routing.bgp.as_ref().filter(|b| b.rpki.on()) else {
        return out;
    };
    if b.rpki.servers.iter().all(|s| s.trim().is_empty()) {
        out.push(format!(
            "{} kontrollerar rutter med RPKI men har ingen server vald.",
            n.name
        ));
    }
    let mut roas: Vec<Roa> = Vec::new();
    for s in b.rpki.servers.iter().filter(|s| !s.trim().is_empty()) {
        match server_address(t, n, s) {
            None => out.push(format!(
                "{}: det finns ingen RPKI-server som heter {}.",
                n.name,
                s.trim()
            )),
            Some(_) => {
                if let Some(server) = t.nodes.iter().find(|x| x.name == s.trim()).and_then(server_of)
                    && roas.is_empty()
                {
                    roas = server.roas.clone();
                }
            }
        }
    }
    // Egna nät som den egna servern ser som ogiltiga.
    for net in &b.networks {
        let p: Option<(IpAddr, u8)> = frr::prefix_of(net)
            .map(|(a, l)| (a.into(), l))
            .or_else(|| frr::prefix6_of(net).map(|(a, l)| (a.into(), l)));
        if let Some((a, len)) = p
            && validate(&roas, a, len, b.asn) == State::Invalid
        {
            out.push(format!(
                "{} annonserar {a}/{len}, men ROA:erna säger att AS {} inte får det. Andra kan neka rutten.",
                n.name, b.asn
            ));
        }
    }
    out
}

/// Raden mellan delarna i [`show_script`]s utskrift.
const SECTION: &str = "== ";

/// Skriptet som frågar nodens `bgpd` om RPKI: `$1` är katalogen.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser RPKI-läget från nodens bgpd.
export VTYSH_PAGER=cat
for c in "show rpki cache-connection" "show rpki prefix-table" "show bgp ipv4 unicast" "show bgp ipv6 unicast"; do
    echo "== $c"
    vtysh --vty_socket "$1" -c "$c"
done
"#
}

/// argv som läser RPKI-läget.
pub fn show_argv(node: &str) -> Vec<String> {
    crate::frr::script_argv(show_script(), crate::frr::SHOW_NAME, node)
}

/// Det som liveinfon och ögonblicksbilden visar.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Status {
    pub connected: bool,
    /// Raderna om servrarna.
    pub caches: Vec<String>,
    pub roas: usize,
    pub routes: Vec<(State, String)>,
}

/// Utskriften för kommandot `command` ur [`show_script`].
pub fn section(text: &str, command: &str) -> String {
    text.lines()
        .skip_while(|l| l.strip_prefix(SECTION) != Some(command))
        .skip(1)
        .take_while(|l| !l.starts_with(SECTION))
        .map(|l| format!("{l}\n"))
        .collect::<String>()
        .trim_end()
        .to_string()
}

/// Tolkar [`show_script`]s utskrift.
pub fn parse_status(text: &str) -> Status {
    let mut out = Status::default();
    let mut part = "";
    let mut table = String::new();
    let mut routes = String::new();
    for line in text.lines() {
        if let Some(c) = line.strip_prefix(SECTION) {
            part = c;
            continue;
        }
        match part {
            "show rpki cache-connection" => {
                if line.starts_with("rpki ") {
                    out.caches.push(line.trim().to_string());
                }
                out.connected |= connected(line);
            }
            "show rpki prefix-table" => {
                table.push_str(line);
                table.push('\n');
            }
            p if p.starts_with("show bgp ") => {
                routes.push_str(line);
                routes.push('\n');
            }
            _ => {}
        }
    }
    out.roas = roa_count(&table).unwrap_or(0);
    out.routes = route_states(&routes);
    out
}

/// En rutt i `show bgp ... unicast`: tecknet för RPKI och nätet.
pub fn route_states(text: &str) -> Vec<(State, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut c = line.chars();
        let state = match c.next() {
            Some('V') => State::Valid,
            Some('I') => State::Invalid,
            Some('N') => State::NotFound,
            _ => continue,
        };
        if !matches!(c.next(), Some('*' | ' ' | 's' | 'd' | 'h' | 'r' | 'S')) {
            continue;
        }
        // Raderna för fler vägar till samma nät saknar nätet.
        if let Some(net) = line[1..].split_whitespace().nth(1).filter(|x| x.contains('/')) {
            out.push((state, net.to_string()));
        }
    }
    out
}

/// Antalet ROA:er i `show rpki prefix-table`.
pub fn roa_count(table: &str) -> Option<usize> {
    let counts: Vec<usize> = table
        .lines()
        .filter_map(|l| l.strip_prefix("Number of IPv"))
        .filter_map(|l| l.rsplit(':').next()?.trim().parse().ok())
        .collect();
    (!counts.is_empty()).then(|| counts.iter().sum())
}

/// Har routern kontakt med någon server, enligt `show rpki cache-connection`?
pub fn connected(cache: &str) -> bool {
    cache.lines().any(|l| l.trim_end().ends_with("(connected)"))
}

/// Ett förslags rad i en lista.
pub fn describe(r: &Roa) -> String {
    let max = match r.max_length {
        0 => String::new(),
        m => format!(" upp till /{m}"),
    };
    format!("{}{max} av AS {}", r.prefix.trim(), r.asn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgppol::Action;
    use crate::model::{NodeKind, ServiceEngine};

    fn roa(prefix: &str, max_length: u8, asn: u32) -> Roa {
        Roa {
            prefix: prefix.into(),
            max_length,
            asn,
        }
    }

    fn state(roas: &[Roa], net: &str, asn: u32) -> State {
        let (a, l) = net.split_once('/').unwrap();
        validate(roas, a.parse().unwrap(), l.parse().unwrap(), asn)
    }

    #[test]
    fn ursprungskontrollen_foljer_rfc_6811() {
        let roas = [
            roa("203.0.113.7/24", 0, 65001),
            roa("fd00:1::/48", 56, 65001),
            roa("10.0.0.0/8", 16, 65002),
            roa("10.0.0.0/16", 24, 65003),
        ];
        assert_eq!(state(&roas, "203.0.113.0/24", 65001), State::Valid);
        assert_eq!(state(&roas, "203.0.113.0/24", 65002), State::Invalid);
        // Maxlängden: en smalare del är ogiltig även från rätt AS.
        assert_eq!(state(&roas, "203.0.113.0/25", 65001), State::Invalid);
        assert_eq!(state(&roas, "203.0.112.0/23", 65001), State::NotFound);
        assert_eq!(state(&roas, "fd00:1:0:100::/56", 65001), State::Valid);
        assert_eq!(state(&roas, "fd00:1:0:100::/64", 65001), State::Invalid);
        // En av flera täckande ROA:er räcker.
        assert_eq!(state(&roas, "10.0.1.0/24", 65003), State::Valid);
        assert_eq!(state(&roas, "10.1.0.0/16", 65002), State::Valid);
        assert_eq!(state(&[], "10.0.0.0/8", 1), State::NotFound);
        for bad in [
            roa("10.0.0.0/24", 16, 1),
            roa("10.0.0.0/24", 33, 1),
            roa("10.0.0.0/24", 0, 0),
            roa("x", 0, 1),
        ] {
            assert!(parsed(&bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn filen_till_stayrtr() {
        let s = Service {
            kind: ServiceKind::Rpki,
            engine: ServiceEngine::Stayrtr,
            roas: vec![
                roa("203.0.113.9/24", 0, 65001),
                roa("203.0.113.9/24", 0, 65001),
                roa("\"}]}", 0, 1),
            ],
            ..Service::default()
        };
        assert_eq!(
            json(&s),
            r#"{"roas":[{"asn":65001,"maxLength":24,"prefix":"203.0.113.0/24"}]}"#
        );
    }

    #[test]
    fn route_mapen_med_kontrollen() {
        let reject = inbound_config("NL-1-IN", &[], false, 1, Mode::Reject);
        assert_eq!(
            reject,
            "! rpki-start\nroute-map NL-1-IN deny 1\n match rpki invalid\nexit\n! rpki-slut\n\
             route-map NL-1-IN permit 10\nexit\n"
        );
        assert_eq!(strip(&reject), "route-map NL-1-IN permit 10\nexit\n");
        assert_eq!(inbound_config("N", &[], false, 1, Mode::Mark), "");
        let rules = [
            Rule {
                action: Action::Deny,
                prefixes: vec![bgppol::PrefixMatch {
                    prefix: "10.0.0.0/8".into(),
                    ge: 0,
                    le: 0,
                }],
                ..Rule::default()
            },
            Rule {
                med: Some(3),
                ..Rule::default()
            },
        ];
        let prefer = inbound_config("N", &rules, false, 1, Mode::Prefer);
        assert!(prefer.contains("route-map N deny 10\n"), "{prefer}");
        assert!(
            prefer.contains(
                "route-map N permit 18\n match rpki valid\n set local-preference 200\n set metric 3\nexit\n"
            ),
            "{prefer}"
        );
        assert!(
            prefer.contains(
                "route-map N permit 19\n match rpki invalid\n set local-preference 50\n set metric 3\nexit\n"
            ),
            "{prefer}"
        );
        assert!(prefer.contains("route-map N permit 20\n set metric 3\nexit\n"));
        // En nekande regel dubbleras inte.
        assert_eq!(prefer.matches("deny 10").count(), 1);
    }

    #[test]
    fn modellen_tolkar_som_konfigurationen() {
        let net: (IpAddr, u8) = ("10.0.0.0".parse().unwrap(), 8);
        let base = bgppol::Attrs {
            local_pref: 100,
            med: None,
            as_path: vec![2],
            communities: Default::default(),
        };
        let run = |mode, state, rules: &[Rule]| {
            let mut a = base.clone();
            apply(mode, state, rules, 1, net, &mut a).then_some(a.local_pref)
        };
        assert_eq!(run(Mode::Reject, State::Invalid, &[]), None);
        assert_eq!(run(Mode::Reject, State::NotFound, &[]), Some(100));
        assert_eq!(run(Mode::Prefer, State::Valid, &[]), Some(200));
        assert_eq!(run(Mode::Prefer, State::Invalid, &[]), Some(50));
        assert_eq!(run(Mode::Mark, State::Invalid, &[]), Some(100));
        let own = [Rule {
            local_pref: Some(300),
            ..Rule::default()
        }];
        assert_eq!(run(Mode::Prefer, State::Valid, &own), Some(300));
    }

    #[test]
    fn forslag_hoppar_over_andras_delnat() {
        let mut t = Topology::default();
        for (asn, net) in [(65001, "203.0.113.0/24"), (65002, "203.0.113.0/25")] {
            let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
            t.node_mut(id).unwrap().ns.routing.bgp = Some(frr::Bgp {
                asn,
                networks: vec![net.into()],
                ..Default::default()
            });
        }
        let (roas, skipped) = suggest(&t);
        assert_eq!(roas, vec![roa("203.0.113.0/24", 0, 65001)]);
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].contains("AS 65002"));
    }

    #[test]
    fn utskrifterna_tolkas() {
        let routes = "   Network          Next Hop\n\
                      V*> 203.0.113.0/24   10.0.0.3   0 200 0 65001 i\n\
                      I*> 203.0.113.0/25   10.0.0.4   0 0 65002 i\n\
                      N*                   10.0.0.5   0 0 65002 i\n\
                      N*>  10.0.0.0/8      10.0.0.4   0 0 65002 i\n";
        assert_eq!(
            route_states(routes),
            vec![
                (State::Valid, "203.0.113.0/24".to_string()),
                (State::Invalid, "203.0.113.0/25".to_string()),
                (State::NotFound, "10.0.0.0/8".to_string()),
            ]
        );
        assert_eq!(
            roa_count("Number of IPv4 Prefixes: 2\nNumber of IPv6 Prefixes: 1\n"),
            Some(3)
        );
        let status = parse_status(
            "== show rpki cache-connection\nConnected to group 1\nrpki tcp cache 10.0.0.1 8282 pref 1 (connected)\n\
             == show rpki prefix-table\nNumber of IPv4 Prefixes: 4\n== show bgp ipv4 unicast\nV*> 10.0.0.0/8  1.1.1.1\n",
        );
        assert_eq!((status.connected, status.roas, status.routes.len()), (true, 4, 1));
        assert!(connected("rpki tcp cache 10.0.0.1 8282 pref 1 (connected)\n"));
        assert!(!connected("rpki tcp cache 10.0.0.1 8282 pref 1\n"));
    }

    #[test]
    fn allow_slapper_bara_fram_de_fasta_skripten() {
        use crate::allow::check;
        let t = (crate::templates::all()
            .iter()
            .find(|x| x.id == "rpki")
            .unwrap()
            .build)();
        let srv = t.nodes.iter().find(|n| n.name == "rpki").unwrap();
        let in_ns = |v: Vec<String>| crate::services::in_ns(srv, v);
        let start = in_ns(start_argv(srv, 0));
        for c in [setup_argv(srv, 0), start.clone(), show_argv("transit")] {
            assert_eq!(check(&c), Ok(()), "{c:?}");
        }
        for (at, bad) in [
            (start.len() - 1, "0"),
            (start.len() - 1, "8282;id"),
            (start.len() - 2, "/tmp/x"),
        ] {
            let mut c = start.clone();
            c[at] = bad.into();
            assert!(check(&c).is_err(), "{c:?}");
        }
        let mut c = setup_argv(srv, 0);
        *c.last_mut().unwrap() = "$(id)".into();
        assert!(check(&c).is_err());
        c = setup_argv(srv, 0);
        c[4] = "/etc".into();
        assert!(check(&c).is_err());
        let mut c = show_argv("transit");
        *c.last_mut().unwrap() = "/etc".into();
        assert!(check(&c).is_err());
    }

    #[test]
    fn mallen_bygger_och_andrade_roa_startar_inte_om() {
        use crate::plan::{self, PlanOptions};
        let t = (crate::templates::all()
            .iter()
            .find(|x| x.id == "rpki")
            .unwrap()
            .build)();
        let problems = crate::validate::validate(&t);
        assert!(
            !problems
                .iter()
                .any(|p| p.severity == crate::validate::Severity::Error),
            "{problems:?}"
        );
        let text = |p: &plan::Plan| {
            p.steps
                .iter()
                .flat_map(|s| &s.cmds)
                .map(|c| c.argv.join(" "))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let opts = PlanOptions::default();
        let build = text(&plan::build_plan(&t, &opts));
        assert!(build.contains("natlabb-rpki-start /run/natlabb/svc/rpki/s0 8282"));
        let conf = crate::frr::configs(&t, t.nodes.iter().find(|n| n.name == "transit").unwrap());
        let bgpd = &conf.iter().find(|c| c.0 == "bgpd").unwrap().1;
        assert!(bgpd.contains("rpki\n rpki polling_period 10\n rpki retry_interval 5\n rpki cache 10.9.0.2 8282 preference 1\nexit\n"));
        assert!(bgpd.contains("neighbor 10.0.2.2 route-map NL-3-IN in"), "{bgpd}");
        assert!(bgpd.contains("route-map NL-3-IN deny 1\n match rpki invalid\n"));
        // Bara ROA:erna: filen skrivs om, varken stayrtr eller bgpd startas om.
        let mut new = t.clone();
        let srv = new.nodes.iter_mut().find(|n| n.name == "rpki").unwrap();
        srv.ns.services[0].roas[0].asn = 65002;
        let diff = text(&plan::diff_plan(&t, &new, &opts));
        assert!(diff.contains("natlabb-rpki /run/natlabb/svc/rpki/s0"), "{diff}");
        assert!(
            !diff.contains("natlabb-rpki-start") && !diff.contains("natlabb-stop"),
            "{diff}"
        );
        assert!(!diff.contains("natlabb-frr"), "{diff}");
    }
}
