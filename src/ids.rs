//! IDS/IPS i labben: Suricata och Snort.
//!
//! En IDS/IPS är en vanlig L3-nod (oftast en router) med `ns.services` och
//! `ServiceKind::Ids`, som webbservern i `crate::services`. Nätlabb skriver
//! tjänstens konfiguration och regler och startar värdens eget program inuti
//! nodens namnrymd.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     service.conf   suricata.yaml eller snort.conf
//!     local.rules    reglerna, samma text för båda motorerna
//!     service.pid    pid-filen som stoppet och liveinfon läser
//!     eve.json       Suricatas larm (en JSON-rad per larm)
//!     alert          Snorts larm (alert_fast)
//!     error.log      motorns egna meddelanden och startmeddelanden
//! ```
//!
//! Två lägen:
//!
//! - **IDS** lyssnar på ett gränssnitt i noden (Suricata med af-packet, Snort
//!   med pcap) och skriver larm. Trafiken påverkas inte. På en router ser
//!   motorn allt som passerar gränssnittet. En regel med åtgärden "stoppa"
//!   blir ett larm i det här läget.
//! - **IPS** sitter inline: en kö-regel (NFQUEUE) skickar paketen till motorn,
//!   som släpper igenom dem eller stoppar dem när en droppregel matchar. På en
//!   router läggs regeln i `forward`, på en dator i `input` och `output`.
//!
//! Kö-regeln ligger i en egen nft-tabell, `natlabb_ids`, i nodens namnrymd och
//! har `bypass`, så trafiken går vidare om motorn inte kör. Saknar kärnan
//! `nft_queue` (en del kärnor har bara xtables-målet NFQUEUE) lägger skriptet
//! regeln i en egen kedja `NATLABB_IDS` med `iptables-nft` i stället.
//!
//! Reglerna är ett litet urval (protokoll, målport och en text som ska finnas
//! i innehållet) som skrivs som vanliga regler i båda motorernas syntax. Namn
//! och text kontrolleras innan de skrivs, så en labbfil kan inte smyga in egna
//! regelalternativ.
//!
//! Båda programmen startas i bakgrunden av ett fast skript som skriver
//! pid-filen och väntar tills motorn har sagt att den är igång, så att trafiken
//! som skickas direkt efter bygget inte missas.

use crate::model::{IdsAction, IdsMode, IdsProto, IdsRule, Node, Service, ServiceEngine, ServiceKind};

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-ids";
/// `$0` i skriptet som startar motorn.
pub const START_NAME: &str = "natlabb-ids-start";
/// `$0` i skriptet som lägger och tar bort kö-regeln.
pub const QUEUE_NAME: &str = "natlabb-ids-queue";
/// Tabellen som Nätlabb äger i nodens namnrymd för kö-regeln.
pub const TABLE: &str = "natlabb_ids";
/// Gränssnittet en IDS lyssnar på när inget annat anges.
pub const DEFAULT_IFACE: &str = "eth0";
/// Första regelnumret (`sid`). Regel nummer N i listan får `SID_BASE + N`.
pub const SID_BASE: u32 = 1_000_001;
/// Namnet på larmfilen: Suricatas `eve.json`.
pub const EVE_FILE: &str = "eve.json";
/// Namnet på larmfilen: Snorts `alert`.
pub const ALERT_FILE: &str = "alert";

/// Är `s` en IDS/IPS som ska startas med Suricata eller Snort?
pub fn is_ids(s: &Service) -> bool {
    s.kind == ServiceKind::Ids && matches!(s.engine, ServiceEngine::Suricata | ServiceEngine::Snort)
}

/// Är `p` ett av programmen en IDS/IPS startas med?
pub fn program_ok(p: &str) -> bool {
    p == ServiceEngine::Suricata.program() || p == ServiceEngine::Snort.program()
}

/// Är `m` ett av lägena skripten tar (`ids` eller `ips`)?
pub fn mode_ok(m: &str) -> bool {
    m == "ids" || m == "ips"
}

/// Är `a` en handling kö-skriptet tar (`up` eller `down`)?
pub fn queue_action_ok(a: &str) -> bool {
    a == "up" || a == "down"
}

/// Är `h` en av kopplingarna kö-skriptet tar (`forward` eller `local`)?
pub fn hook_ok(h: &str) -> bool {
    h == "forward" || h == "local"
}

/// Läget som ett skript får som argument.
fn mode_word(s: &Service) -> &'static str {
    match s.ids_mode {
        IdsMode::Ids => "ids",
        IdsMode::Ips => "ips",
    }
}

/// Gränssnittet IDS:en lyssnar på: det angivna, annars `eth0`.
pub fn iface(s: &Service) -> String {
    let i = s.ids_iface.trim();
    if i.is_empty() {
        DEFAULT_IFACE.to_string()
    } else {
        i.to_string()
    }
}

/// Är `i` ett gränssnittsnamn som går att ge en motor? Som `nat::iface_ok`,
/// men utan ett inledande `-`, så att namnet aldrig tas för en flagga.
pub fn iface_ok(i: &str) -> bool {
    crate::nat::iface_ok(i) && i.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// Kön tjänst `index` använder. Köerna är per namnrymd, så numret räcker för
/// att skilja två tjänster på samma nod åt.
pub fn queue(index: usize) -> u16 {
    u16::try_from(index).unwrap_or(0)
}

/// Sitter tjänsten inline (IPS) och har alltså en kö-regel?
pub fn is_inline(s: &Service) -> bool {
    is_ids(s) && s.ids_mode == IdsMode::Ips
}

/// Vidarebefordrar noden trafik? Då läggs kö-regeln i `forward`; annars i
/// `input` och `output`, eftersom noden bara ser sin egen trafik.
pub fn forwards(n: &Node) -> bool {
    n.kind == crate::model::NodeKind::Router || n.ns.forwarding
}

/// Kopplingen kö-regeln läggs i (`forward` eller `local`).
fn hook_word(n: &Node) -> &'static str {
    if forwards(n) { "forward" } else { "local" }
}

// ---------------------------------------------------------------- regler

/// Den lilla standarduppsättningen: ICMP, telnet och ett enkelt HTTP-mönster.
/// Alla stoppar trafiken i IPS-läget och larmar i IDS-läget.
pub fn default_rules() -> Vec<IdsRule> {
    vec![
        IdsRule {
            name: "ICMP-ping".into(),
            enabled: true,
            action: IdsAction::Drop,
            proto: IdsProto::Icmp,
            port: 0,
            pattern: String::new(),
        },
        IdsRule {
            name: "Telnet".into(),
            enabled: true,
            action: IdsAction::Drop,
            proto: IdsProto::Tcp,
            port: 23,
            pattern: String::new(),
        },
        IdsRule {
            name: "HTTP-anrop mot /admin".into(),
            enabled: true,
            action: IdsAction::Drop,
            proto: IdsProto::Tcp,
            port: 80,
            pattern: "GET /admin".into(),
        },
    ]
}

/// Ett tecken som får finnas i en regels namn eller text: skrivbar ASCII
/// utom `"`, `;`, `\` och `|`, som har egen betydelse i regelspråket.
fn text_char_ok(c: char) -> bool {
    c.is_ascii() && !c.is_ascii_control() && !matches!(c, '"' | ';' | '\\' | '|')
}

/// Ett regelnamn: 1 till 60 tecken som `text_char_ok` tillåter. Svenska
/// bokstäver tillåts inte, eftersom larmfilerna är ASCII.
pub fn name_ok(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty() && n.len() <= 60 && n.chars().all(text_char_ok)
}

/// En text som ska finnas i innehållet: tom, eller högst 60 tecken som
/// `text_char_ok` tillåter.
pub fn pattern_ok(p: &str) -> bool {
    p.len() <= 60 && p.chars().all(text_char_ok)
}

/// Är regeln välformad? Den som inte är det lämnas bort när reglerna skrivs.
pub fn rule_ok(r: &IdsRule) -> bool {
    name_ok(&r.name) && pattern_ok(&r.pattern)
}

/// Regelns text i Suricatas och Snorts syntax, eller `None` när regeln inte
/// är välformad. `sid` är regelns nummer. I IDS-läge blir en droppregel ett
/// larm, eftersom en IDS inte kan stoppa något.
pub fn rule_line(r: &IdsRule, sid: u32, mode: IdsMode) -> Option<String> {
    if !rule_ok(r) {
        return None;
    }
    let action = match (r.action, mode) {
        (IdsAction::Drop, IdsMode::Ips) => "drop",
        _ => "alert",
    };
    let port = if r.proto.has_ports() && r.port != 0 {
        r.port.to_string()
    } else {
        "any".to_string()
    };
    let mut opts = format!("msg:\"{}\"; ", r.name.trim());
    if !r.pattern.is_empty() {
        opts.push_str(&format!("content:\"{}\"; ", r.pattern));
    }
    Some(format!(
        "{action} {proto} any any -> any {port} ({opts}sid:{sid}; rev:1;)",
        proto = r.proto.program()
    ))
}

/// Innehållet i `local.rules`: en rad per påslagen och välformad regel.
pub fn rules_text(s: &Service) -> String {
    let mut out = String::from("# Nätlabb: regler för IDS/IPS (samma text för Suricata och Snort).\n");
    for (i, r) in s.ids_rules.iter().enumerate() {
        if !r.enabled {
            continue;
        }
        if let Some(line) = rule_line(r, SID_BASE + i as u32, s.ids_mode) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Antalet regler som skrivs till motorn.
pub fn active_rules(s: &Service) -> usize {
    s.ids_rules.iter().filter(|r| r.enabled && rule_ok(r)).count()
}

// ---------------------------------------------------------------- konfiguration

/// Konfigurationen för tjänst `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    match s.engine {
        ServiceEngine::Suricata => suricata_conf(n, s, &p.dir),
        ServiceEngine::Snort => snort_conf(n, s, &p.dir),
        _ => String::new(),
    }
}

/// Suricatas `suricata.yaml`. Den är liten med flit: bara variabler, larmloggen
/// (`eve.json`), af-packet för gränssnittet och reglerna. Kontrollsummorna
/// kontrolleras inte, eftersom paket mellan namnrymder ofta har ofullständiga
/// summor (avlastning), och då skulle motorn kasta dem.
fn suricata_conf(n: &Node, s: &Service, dir: &str) -> String {
    format!(
        "%YAML 1.1\n\
         ---\n\
         # Nätlabb: Suricata ({mode}) på {node}.\n\
         vars:\n\
         \x20 address-groups:\n\
         \x20   HOME_NET: \"any\"\n\
         \x20   EXTERNAL_NET: \"any\"\n\
         default-log-dir: {dir}\n\
         outputs:\n\
         \x20 - eve-log:\n\
         \x20     enabled: yes\n\
         \x20     filetype: regular\n\
         \x20     filename: {EVE_FILE}\n\
         \x20     types:\n\
         \x20       - alert\n\
         af-packet:\n\
         \x20 - interface: {iface}\n\
         \x20   cluster-id: 99\n\
         \x20   cluster-type: cluster_flow\n\
         \x20   defrag: yes\n\
         stream:\n\
         \x20 checksum-validation: no\n\
         default-rule-path: {dir}\n\
         rule-files:\n\
         \x20 - local.rules\n\
         classification-file: /etc/suricata/classification.config\n\
         reference-config-file: /etc/suricata/reference.config\n",
        mode = mode_word(s),
        node = n.name,
        // Ett namn som inte är ett namn (validate varnar) får inte bli egna rader i filen.
        iface = Some(iface(s))
            .filter(|i| iface_ok(i))
            .unwrap_or(DEFAULT_IFACE.into()),
    )
}

/// Snorts `snort.conf`. Den är liten med flit: inga förprocessorer, larm i
/// `alert` (alert_fast) och reglerna. `checksum_mode: none` av samma skäl som
/// hos Suricata.
fn snort_conf(n: &Node, s: &Service, dir: &str) -> String {
    format!(
        "# Nätlabb: Snort ({mode}) på {node}.\n\
         config checksum_mode: none\n\
         config logdir: {dir}\n\
         var HOME_NET any\n\
         var EXTERNAL_NET any\n\
         output alert_fast: {ALERT_FILE}\n\
         include {dir}/local.rules\n",
        mode = mode_word(s),
        node = n.name,
    )
}

/// Filerna skriptet skriver: konfigurationen och reglerna.
pub fn files(n: &Node, index: usize) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    vec![
        ("service.conf".to_string(), config(n, index)),
        ("local.rules".to_string(), rules_text(s)),
    ]
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    name == "service.conf" || name == "local.rules"
}

/// Namnet på larmfilen och sökvägen till den, för motorn i `s`.
pub fn alert_file(node: &str, s: &Service, index: usize) -> (&'static str, String) {
    let p = crate::services::paths_of(node, s, index);
    let name = if s.engine == ServiceEngine::Snort {
        ALERT_FILE
    } else {
        EVE_FILE
    };
    (name, format!("{}/{name}", p.dir))
}

// ---------------------------------------------------------------- skript

/// Det fasta skalskriptet som skriver filerna. Det tar tjänstekatalogen och par
/// av filnamn och base64-kodat innehåll, och tömmer larmfilerna och loggen.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en IDS/IPS-tjänsts konfiguration och regler.
set -e
d="$1"
shift
mkdir -p "$d"
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/$1"
    shift 2
done
: > "$d/error.log"
: > "$d/eve.json"
: > "$d/alert"
chmod 700 "$d"
"#
}

/// argv (utan `ip netns exec`) som skriver filerna.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let mut v: Vec<String> = vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        p.dir.clone(),
    ];
    for (name, content) in files(n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// Det fasta skalskriptet som startar motorn i bakgrunden. Det tar katalogen,
/// programmet, läget (`ids` eller `ips`) och målet: gränssnittet i IDS-läge,
/// kön i IPS-läge.
///
/// Programmen körs direkt (aldrig som en kopia i `/run`) med sökvägen utökad
/// med `/usr/sbin`, där Snort ligger. Skriptet skriver pid-filen själv, eftersom
/// motorerna körs utan att daemonisera, och väntar tills motorn skriver att den
/// är igång. Dör motorn före det blir det ett fel i planen.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar Suricata eller Snort i tjänstekatalogen.
d="$1"
p="$2"
m="$3"
t="$4"
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
log="$d/error.log"
rm -f "$d/service.pid"
: > "$log"
case "$p/$m" in
    suricata/ids)
        suricata -c "$d/service.conf" -l "$d" --af-packet="$t" -k none </dev/null >>"$log" 2>&1 &
        ready="Engine started"
        ;;
    suricata/ips)
        suricata -c "$d/service.conf" -l "$d" -q "$t" -k none </dev/null >>"$log" 2>&1 &
        ready="Engine started"
        ;;
    snort/ids)
        snort -c "$d/service.conf" -l "$d" -i "$t" -k none </dev/null >>"$log" 2>&1 &
        ready="Commencing packet processing"
        ;;
    snort/ips)
        snort -Q --daq nfq --daq-mode inline --daq-var "queue=$t" -c "$d/service.conf" -l "$d" -k none </dev/null >>"$log" 2>&1 &
        ready="Commencing packet processing"
        ;;
    *)
        echo "Nätlabb: okänt program eller läge $p/$m" >>"$log"
        exit 1
        ;;
esac
pid=$!
echo "$pid" > "$d/service.pid"
i=0
while ! grep -q "$ready" "$log"; do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Nätlabb: $p avslutades under starten" >>"$log"
        exit 1
    fi
    i=$((i + 1))
    if [ "$i" -ge 400 ]; then
        echo "Nätlabb: $p blev inte klar" >>"$log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som startar motorn.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let target = match s.ids_mode {
        IdsMode::Ids => iface(s),
        IdsMode::Ips => queue(index).to_string(),
    };
    vec![
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        p.dir,
        s.engine.program().to_string(),
        mode_word(s).to_string(),
        target,
    ]
}

/// Det fasta skalskriptet som lägger (`up`) eller tar bort (`down`) kö-regeln.
/// Det tar handlingen, kön och kopplingen (`forward` eller `local`).
///
/// Regeln ligger i tabellen `natlabb_ids` med prioritet 10, så att den kommer
/// efter brandväggen (`natlabb_fw`, prioritet 0) och bara ser trafik som
/// brandväggen släpper igenom. `bypass` släpper igenom trafiken när ingen
/// motor lyssnar på kön. Saknar kärnan `nft_queue` används `iptables` i stället
/// (xtables-målet NFQUEUE), i en egen kedja som hoppas till från
/// `FORWARD`, eller `INPUT` och `OUTPUT`.
pub fn queue_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: lägger eller tar bort NFQUEUE-regeln för IPS-läget.
a="$1"
q="$2"
h="$3"
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
if [ "$h" = forward ]; then
    hooks="forward"
else
    hooks="input output"
fi
clear() {
    nft delete table ip natlabb_ids 2>/dev/null
    if command -v iptables >/dev/null 2>&1; then
        for c in FORWARD INPUT OUTPUT; do
            while iptables -w -D "$c" -j NATLABB_IDS 2>/dev/null; do :; done
        done
        iptables -w -F NATLABB_IDS 2>/dev/null
        iptables -w -X NATLABB_IDS 2>/dev/null
    fi
    return 0
}
clear
if [ "$a" = down ]; then
    exit 0
fi
rules="table ip natlabb_ids {"
for c in $hooks; do
    rules="$rules chain $c { type filter hook $c priority 10; policy accept; queue num $q bypass; };"
done
rules="$rules }"
if printf '%s\n' "$rules" | nft -f - 2>/dev/null; then
    exit 0
fi
# Kärnan saknar nft_queue: använd xtables-målet NFQUEUE.
if ! command -v iptables >/dev/null 2>&1; then
    echo "Nätlabb: kärnan saknar nft queue och iptables finns inte" >&2
    exit 1
fi
iptables -w -N NATLABB_IDS || exit 1
iptables -w -A NATLABB_IDS -j NFQUEUE --queue-num "$q" --queue-bypass || exit 1
for c in $hooks; do
    iptables -w -I "$(echo "$c" | tr a-z A-Z)" 1 -j NATLABB_IDS || exit 1
done
"#
}

/// argv (utan `ip netns exec`) som lägger (`up`) eller tar bort kö-regeln.
pub fn queue_argv(n: &Node, index: usize, up: bool) -> Vec<String> {
    vec![
        "sh".to_string(),
        "-c".to_string(),
        queue_script().to_string(),
        QUEUE_NAME.to_string(),
        if up { "up" } else { "down" }.to_string(),
        queue(index).to_string(),
        hook_word(n).to_string(),
    ]
}

// ---------------------------------------------------------------- larm

/// Ett larm ur larmfilen.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Alert {
    /// Tiden, t.ex. `17:56:28`.
    pub time: String,
    /// Raden som liveinfon visar.
    pub text: String,
    /// Stoppades paketet?
    pub dropped: bool,
}

/// Tolkar larmfilens text för motorn `engine`: Suricatas `eve.json` eller
/// Snorts `alert`. Rader som inte är larm hoppas över.
pub fn parse_alerts(engine: ServiceEngine, text: &str) -> Vec<Alert> {
    text.lines()
        .filter_map(|l| match engine {
            ServiceEngine::Snort => parse_snort(l),
            _ => parse_eve(l),
        })
        .collect()
}

/// Kortar `12/10-17:56:28.458537` eller `2026-12-10T17:56:48.658716+0000` till
/// klockslaget.
fn clock(ts: &str) -> String {
    let after = ts.rsplit(['T', '-']).next().unwrap_or(ts);
    after.split(['.', '+']).next().unwrap_or(after).to_string()
}

/// Ett larm ur en rad i Suricatas `eve.json`.
fn parse_eve(line: &str) -> Option<Alert> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if v.get("event_type")?.as_str()? != "alert" {
        return None;
    }
    let a = v.get("alert")?;
    let sig = a.get("signature").and_then(|x| x.as_str()).unwrap_or("");
    let dropped = a.get("action").and_then(|x| x.as_str()) == Some("blocked");
    let end = |ip: &str, port: &str| {
        let ip = v.get(ip).and_then(|x| x.as_str()).unwrap_or("?");
        match v.get(port).and_then(serde_json::Value::as_u64) {
            Some(p) if p != 0 => format!("{ip}:{p}"),
            _ => ip.to_string(),
        }
    };
    let proto = v.get("proto").and_then(|x| x.as_str()).unwrap_or("");
    Some(Alert {
        time: clock(v.get("timestamp").and_then(|x| x.as_str()).unwrap_or("")),
        text: format!(
            "{} -> {} {proto}: {sig} ({})",
            end("src_ip", "src_port"),
            end("dest_ip", "dest_port"),
            if dropped { "stoppad" } else { "larm" }
        ),
        dropped,
    })
}

/// Ett larm ur en rad i Snorts `alert`:
/// `12/10-17:56:28.458537  [Drop] [**] [1:1000001:1] ICMP-ping [**] [Priority: 0] {ICMP} 10.9.1.2 -> 10.9.2.2`.
fn parse_snort(line: &str) -> Option<Alert> {
    let (head, rest) = line.split_once("[**]")?;
    let (msg, tail) = rest.split_once("[**]")?;
    let dropped = head.contains("[Drop]");
    let time = clock(head.split_whitespace().next()?);
    // Meddelandet börjar efter `[gid:sid:rev]`.
    let msg = msg.trim();
    let msg = match msg.strip_prefix('[').and_then(|m| m.split_once(']')) {
        Some((_, m)) => m.trim(),
        None => msg,
    };
    // `{ICMP} 10.9.1.2 -> 10.9.2.2` står sist.
    let flow = tail.rsplit_once('{').map(|(_, f)| f).unwrap_or("");
    let (proto, ends) = flow.split_once('}').unwrap_or(("", flow));
    Some(Alert {
        time,
        text: format!(
            "{} {}: {msg} ({})",
            ends.trim(),
            proto.trim(),
            if dropped { "stoppad" } else { "larm" }
        ),
        dropped,
    })
}

// ---------------------------------------------------------------- kontroller

/// Mapparna där Snort och libdaq lägger sina DAQ-moduler.
const DAQ_DIRS: [&str; 4] = [
    "/usr/lib/x86_64-linux-gnu/daq",
    "/usr/lib/aarch64-linux-gnu/daq",
    "/usr/lib/daq",
    "/usr/local/lib/daq",
];

/// Har datorn en NFQ-modul för Snort (`daq_nfq.so`)? Utan den kan Snort bara
/// köra i IDS-läge.
pub fn snort_has_nfq() -> bool {
    DAQ_DIRS
        .iter()
        .any(|d| std::path::Path::new(d).join("daq_nfq.so").exists())
}

/// Problem med IDS/IPS-tjänsten `s` på `n`. `validate` visar dem som varningar.
pub fn problems(t: &crate::model::Topology, n: &Node, s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    for r in &s.ids_rules {
        if !rule_ok(r) {
            out.push(format!(
                "Regeln \"{}\" skrivs inte: namnet måste vara 1 till 60 tecken och namnet och \
                 texten får bara ha vanliga tecken utan \" ; \\ och |.",
                r.name.trim()
            ));
        }
    }
    if active_rules(s) == 0 {
        out.push(format!(
            "{} i {} har inga påslagna regler, så den larmar aldrig.",
            s.kind.label(),
            n.name
        ));
    }
    let i = iface(s);
    if !iface_ok(&i) {
        out.push(format!(
            "\"{i}\" är inget giltigt gränssnittsnamn, så IDS:en kan inte lyssna."
        ));
    } else if s.ids_mode == IdsMode::Ids
        && !t
            .links_of(n.id)
            .filter_map(|l| l.ends_for(n.id))
            .any(|(ep, _)| ep.iface.name == i)
    {
        out.push(format!(
            "{} i {} lyssnar på {i}, men enheten har inget gränssnitt med det namnet.",
            s.kind.label(),
            n.name
        ));
    }
    if s.ids_mode == IdsMode::Ips {
        if !forwards(n) {
            out.push(format!(
                "IPS-läget i {} ser bara enhetens egen trafik, eftersom den inte vidarebefordrar \
                 något. Sätt IDS/IPS på en router eller brandvägg för att stoppa trafik mellan nät.",
                n.name
            ));
        }
        if s.engine == ServiceEngine::Snort
            && crate::deps::find_in_path("snort").is_some()
            && !snort_has_nfq()
        {
            out.push(
                "Snort saknar NFQ-modulen (daq_nfq.so), så IPS-läget går inte att köra med \
                 Snort här. Använd Suricata eller IDS-läget."
                    .into(),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Topology};

    fn node(engine: ServiceEngine, mode: IdsMode) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "ids1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Ids,
            engine,
            ids_mode: mode,
            ids_rules: default_rules(),
            ..Service::default()
        }];
        n
    }

    #[test]
    fn standardreglerna_skrivs_for_bada_lagen() {
        let n = node(ServiceEngine::Suricata, IdsMode::Ips);
        let t = rules_text(&n.ns.services[0]);
        assert!(t.contains("drop icmp any any -> any any (msg:\"ICMP-ping\"; sid:1000001; rev:1;)"));
        assert!(t.contains("drop tcp any any -> any 23 (msg:\"Telnet\"; sid:1000002; rev:1;)"));
        assert!(t.contains(
            "drop tcp any any -> any 80 (msg:\"HTTP-anrop mot /admin\"; content:\"GET /admin\"; sid:1000003; rev:1;)"
        ));
        // En IDS kan inte stoppa något: droppreglerna blir larm.
        let n = node(ServiceEngine::Snort, IdsMode::Ids);
        let t = rules_text(&n.ns.services[0]);
        assert!(!t.contains("drop "));
        assert_eq!(t.matches("alert ").count(), 3);
    }

    #[test]
    fn ett_ogiltigt_granssnitt_skrivs_inte_i_suricatas_fil() {
        let mut n = node(ServiceEngine::Suricata, IdsMode::Ips);
        n.ns.services[0].ids_iface = "eth0\nplugins: [x]".into();
        let c = suricata_conf(&n, &n.ns.services[0], "/run/x");
        assert!(!c.contains("plugins") && c.contains("- interface: eth0\n"), "{c}");
    }

    #[test]
    fn avslagna_och_felaktiga_regler_skrivs_inte() {
        let mut n = node(ServiceEngine::Suricata, IdsMode::Ips);
        let s = &mut n.ns.services[0];
        s.ids_rules[1].enabled = false;
        s.ids_rules.push(IdsRule {
            name: "ond\"; sid:1;".into(),
            ..IdsRule::default()
        });
        s.ids_rules.push(IdsRule {
            name: "ond text".into(),
            pattern: "a|00|b".into(),
            ..IdsRule::default()
        });
        s.ids_rules.push(IdsRule {
            name: "  ".into(),
            ..IdsRule::default()
        });
        let t = rules_text(s);
        assert!(!t.contains("Telnet"));
        assert!(!t.contains("ond"));
        // Numret följer platsen i listan, så en avslagen regel flyttar inga andra.
        assert!(t.contains("sid:1000001;") && t.contains("sid:1000003;"));
        assert!(!t.contains("sid:1000002;"));
        assert_eq!(active_rules(s), 2);
        assert!(!rule_ok(&s.ids_rules[3]) && !rule_ok(&s.ids_rules[4]) && !rule_ok(&s.ids_rules[5]));
        // Port och text i en ICMP-regel ger ingen port.
        let r = IdsRule {
            name: "x".into(),
            proto: IdsProto::Icmp,
            port: 80,
            ..IdsRule::default()
        };
        assert_eq!(
            rule_line(&r, 5, IdsMode::Ids).unwrap(),
            "alert icmp any any -> any any (msg:\"x\"; sid:5; rev:1;)"
        );
    }

    #[test]
    fn suricatas_konfiguration() {
        let n = node(ServiceEngine::Suricata, IdsMode::Ids);
        let p = crate::services::paths("ids1", 0);
        let c = config(&n, 0);
        assert!(c.starts_with("%YAML 1.1\n---\n"));
        assert!(c.contains(&format!("default-log-dir: {}\n", p.dir)));
        assert!(c.contains("filename: eve.json"));
        assert!(c.contains("- interface: eth0"));
        assert!(c.contains("checksum-validation: no"));
        assert!(c.contains(&format!("default-rule-path: {}\n", p.dir)));
        assert!(c.contains("- local.rules"));
        let mut n2 = n.clone();
        n2.ns.services[0].ids_iface = "eth3".into();
        assert!(config(&n2, 0).contains("- interface: eth3"));
    }

    #[test]
    fn snorts_konfiguration() {
        let n = node(ServiceEngine::Snort, IdsMode::Ids);
        let p = crate::services::paths("ids1", 0);
        let c = config(&n, 0);
        assert!(c.contains("config checksum_mode: none"));
        assert!(c.contains(&format!("config logdir: {}\n", p.dir)));
        assert!(c.contains("output alert_fast: alert"));
        assert!(c.contains(&format!("include {}/local.rules", p.dir)));
        // En annan motor ger ingen konfiguration.
        let mut n2 = n;
        n2.ns.services[0].engine = ServiceEngine::Nginx;
        assert!(config(&n2, 0).is_empty());
    }

    #[test]
    fn filerna_och_skripten_ar_fasta() {
        let mut n = node(ServiceEngine::Suricata, IdsMode::Ips);
        let a = setup_argv(&n, 0);
        assert_eq!(&a[..4], ["sh", "-c", setup_script(), SETUP_NAME]);
        assert_eq!(a[4], "/run/natlabb/svc/ids1/s0");
        assert_eq!((a.len() - 5) / 2, 2);
        assert_eq!(a[5], "service.conf");
        assert_eq!(a[7], "local.rules");
        for pair in a[5..].chunks(2) {
            assert!(file_ok(&pair[0]));
            assert!(
                pair[1]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            );
        }
        assert!(!file_ok("eve.json") && !file_ok("../service.conf"));
        // IPS startar med kön, IDS med gränssnittet.
        let s = start_argv(&n, 0);
        assert_eq!(&s[..4], ["sh", "-c", start_script(), START_NAME]);
        assert_eq!(&s[4..], ["/run/natlabb/svc/ids1/s0", "suricata", "ips", "0"]);
        n.ns.services[0].ids_mode = IdsMode::Ids;
        n.ns.services[0].engine = ServiceEngine::Snort;
        n.ns.services[0].ids_iface = "eth2".into();
        let s = start_argv(&n, 0);
        assert_eq!(&s[4..], ["/run/natlabb/svc/ids1/s0", "snort", "ids", "eth2"]);
        // Kö-regeln: på en router i `forward`, annars i `input` och `output`.
        let q = queue_argv(&n, 0, true);
        assert_eq!(&q[..4], ["sh", "-c", queue_script(), QUEUE_NAME]);
        assert_eq!(&q[4..], ["up", "0", "forward"]);
        assert_eq!(queue_argv(&n, 3, false)[4..], ["down", "3", "forward"]);
        n.kind = NodeKind::Pc;
        n.ns.forwarding = false;
        assert_eq!(queue_argv(&n, 0, true)[6], "local");
        n.ns.forwarding = true;
        assert_eq!(queue_argv(&n, 0, true)[6], "forward");
    }

    #[test]
    fn skripten_kor_programmen_direkt_och_skriver_pid_filen() {
        let s = start_script();
        assert!(s.contains("suricata -c \"$d/service.conf\" -l \"$d\" --af-packet=\"$t\""));
        assert!(s.contains("suricata -c \"$d/service.conf\" -l \"$d\" -q \"$t\""));
        assert!(s.contains("snort -c \"$d/service.conf\" -l \"$d\" -i \"$t\""));
        assert!(s.contains("snort -Q --daq nfq --daq-mode inline --daq-var \"queue=$t\""));
        assert!(s.contains("echo \"$pid\" > \"$d/service.pid\""));
        assert!(s.contains("/usr/sbin"));
        // Ingen kopia i /run: programmet slås upp i sökvägen.
        assert!(!s.contains("cp "));
        let q = queue_script();
        assert!(q.contains("table ip natlabb_ids"));
        // Kedjorna ligger på samma rad, och då kräver nft ett semikolon efter
        // varje. Utan det misslyckas läsningen och bara iptables återstår.
        assert!(q.contains("queue num $q bypass; };\""));
        assert!(q.contains("hook $c priority 10"));
        assert!(q.contains("NATLABB_IDS"));
        assert!(setup_script().contains("base64 -d"));
    }

    #[test]
    fn programmen_lagena_och_gransnitten_kontrolleras() {
        assert!(program_ok("suricata") && program_ok("snort"));
        assert!(!program_ok("sh") && !program_ok("") && !program_ok("snort3"));
        assert!(mode_ok("ids") && mode_ok("ips") && !mode_ok("IDS") && !mode_ok(""));
        assert!(queue_action_ok("up") && queue_action_ok("down") && !queue_action_ok("flush"));
        assert!(hook_ok("forward") && hook_ok("local") && !hook_ok("input"));
        assert!(iface_ok("eth0") && iface_ok("eth0.10") && iface_ok("br-lab"));
        assert!(!iface_ok("-i") && !iface_ok("") && !iface_ok("a b") && !iface_ok("eth0;x"));
        assert_eq!(iface(&Service::default()), "eth0");
        let n = node(ServiceEngine::Snort, IdsMode::Ips);
        assert!(is_ids(&n.ns.services[0]) && is_inline(&n.ns.services[0]));
        let mut s = n.ns.services[0].clone();
        s.ids_mode = IdsMode::Ids;
        assert!(!is_inline(&s));
        s.engine = ServiceEngine::Nginx;
        assert!(!is_ids(&s));
    }

    #[test]
    fn larm_ur_eve_json() {
        let text = concat!(
            r#"{"timestamp":"2026-12-10T17:56:48.658716+0000","event_type":"alert","src_ip":"10.9.1.2","src_port":0,"dest_ip":"10.9.2.2","dest_port":0,"proto":"ICMP","alert":{"action":"allowed","signature_id":1000001,"signature":"ICMP-ping"}}"#,
            "\n",
            r#"{"timestamp":"2026-12-10T17:56:49.000001+0000","event_type":"flow"}"#,
            "\n",
            "inte json\n",
            r#"{"timestamp":"2026-12-10T17:57:01.100000+0000","event_type":"alert","src_ip":"10.9.1.2","src_port":40000,"dest_ip":"10.9.2.2","dest_port":80,"proto":"TCP","alert":{"action":"blocked","signature_id":1000003,"signature":"HTTP-anrop mot /admin"}}"#,
            "\n",
        );
        let a = parse_alerts(ServiceEngine::Suricata, text);
        assert_eq!(a.len(), 2, "{a:?}");
        assert_eq!(a[0].time, "17:56:48");
        assert_eq!(a[0].text, "10.9.1.2 -> 10.9.2.2 ICMP: ICMP-ping (larm)");
        assert!(!a[0].dropped);
        assert_eq!(
            a[1].text,
            "10.9.1.2:40000 -> 10.9.2.2:80 TCP: HTTP-anrop mot /admin (stoppad)"
        );
        assert!(a[1].dropped);
    }

    #[test]
    fn larm_ur_snorts_alert() {
        let text = concat!(
            "12/10-17:56:28.458537  [**] [1:1000001:1] ICMP-ping [**] [Priority: 0] {ICMP} 10.9.1.2 -> 10.9.2.2\n",
            "12/10-17:56:39.978246  [Drop] [**] [1:1000003:1] HTTP-anrop mot /admin [**] [Priority: 0] {TCP} 10.9.1.2:40000 -> 10.9.2.2:80\n",
            "\n",
            "skräp\n",
        );
        let a = parse_alerts(ServiceEngine::Snort, text);
        assert_eq!(a.len(), 2, "{a:?}");
        assert_eq!(a[0].time, "17:56:28");
        assert_eq!(a[0].text, "10.9.1.2 -> 10.9.2.2 ICMP: ICMP-ping (larm)");
        assert!(a[1].dropped);
        assert_eq!(
            a[1].text,
            "10.9.1.2:40000 -> 10.9.2.2:80 TCP: HTTP-anrop mot /admin (stoppad)"
        );
    }

    #[test]
    fn larmfilen_beror_pa_motorn() {
        let mut n = node(ServiceEngine::Suricata, IdsMode::Ids);
        assert_eq!(
            alert_file("ids1", &n.ns.services[0], 0),
            ("eve.json", "/run/natlabb/svc/ids1/s0/eve.json".to_string())
        );
        n.ns.services[0].engine = ServiceEngine::Snort;
        assert_eq!(
            alert_file("ids1", &n.ns.services[0], 1),
            ("alert", "/run/natlabb/svc/ids1/s1/alert".to_string())
        );
    }

    #[test]
    fn problemen_varnar() {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.add_link(a, b);
        let mut n = t.node(a).unwrap().clone();
        n.ns.services = vec![Service {
            kind: ServiceKind::Ids,
            engine: ServiceEngine::Suricata,
            ids_rules: default_rules(),
            ..Service::default()
        }];
        let s = n.ns.services[0].clone();
        assert!(problems(&t, &n, &s).is_empty(), "{:?}", problems(&t, &n, &s));
        // Fel gränssnitt, inga regler och en felformad regel.
        let mut s2 = s.clone();
        s2.ids_iface = "eth9".into();
        s2.ids_rules = vec![IdsRule {
            name: "a;b".into(),
            ..IdsRule::default()
        }];
        let p = problems(&t, &n, &s2);
        assert!(p.iter().any(|x| x.contains("skrivs inte")), "{p:?}");
        assert!(p.iter().any(|x| x.contains("inga påslagna regler")), "{p:?}");
        assert!(p.iter().any(|x| x.contains("inget gränssnitt")), "{p:?}");
        // IPS på en dator ser bara dess egen trafik.
        let mut n3 = t.node(b).unwrap().clone();
        n3.ns.services = vec![s.clone()];
        n3.ns.services[0].ids_mode = IdsMode::Ips;
        let p = problems(&t, &n3, &n3.ns.services[0]);
        assert!(p.iter().any(|x| x.contains("egen trafik")), "{p:?}");
    }
}
