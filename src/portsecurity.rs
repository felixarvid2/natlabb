//! Port security på switchportar.
//!
//! En port med port security får bara använda de MAC-adresser som står i
//! `PortSecurity::allowed` och de som porten lär sig, högst
//! `PortSecurity::max_macs` stycken. Två switchtyper byggs:
//!
//! - I en Linuxbrygga ligger reglerna i en egen nftables-tabell i familjen
//!   `bridge`, en per switch (`natlabb_ps_<nodens id>`) i värdens namnrymd,
//!   där switchen ligger:
//!   - Kända adresser släpps igenom av en egen regel per statisk adress.
//!   - En dynamisk mängd (`set lN`) lär sig nya adresser. Mängden har `size`
//!     lika med det som är kvar av `max_macs` efter de statiska adresserna, så
//!     att en ny adress inte får plats när porten redan är full. Då går
//!     `update`-regeln inte igenom och paketet faller vidare till släppregeln.
//!     Samma regel uppdaterar en känd adress, så att timeouten börjar om.
//!   - `sticky` lärda adresser ligger kvar (ingen timeout). Annars glöms de
//!     efter `LEARN_SECS` sekunder utan trafik.
//!   - Vid en överträdelse släpps paketet. `restrict` och `shutdown` räknar och
//!     loggar det också med prefixet `natlabb ps <port> `, så att liveinfon
//!     kan visa överträdelserna.
//! - I en Open vSwitch ligger reglerna som OpenFlow-flöden (`ovs-ofctl`), i
//!   tabellerna [`OVS_PORT_TABLE`] och [`OVS_VERDICT_TABLE`]:
//!   - Ett ingressflöde per port skickar paketen till port security-tabellen
//!     och vidare till avgörandet i tabell 201.
//!   - Statiska adresser och inlärda adresser sätter en bit i `reg0`.
//!   - En inlärningsregel med `learn`/`limit` lär sig nya adresser, högst
//!     lika många som det finns plats för efter de statiska. En adress som
//!     inte får plats lämnar biten noll och paketet släpps. Icke-sticky
//!     adresser får `idle_timeout`, sticky får ingen timeout.
//!   - Släppregeln räknar överträdelserna i sin paketräknare.
//!   - Alla flöden har Nätlabbs kaka ([`OVS_COOKIE`]), så att bara Nätlabbs
//!     egna flöden tas bort vid ombygge och nedrivning.
//!
//! Vid åtgärden "stäng av porten" startar planen en vakt per port
//! ([`guard_script`]). Vakten läser kärnloggen (`dmesg -W`) respektive
//! OpenFlow-räknaren och stänger av porten med `ip link set ... down` när
//! en överträdelse syns. Bara ett gränssnitt som verkligen är en port i
//! labbets switch får stängas av, så vakten kan aldrig röra datorns egna
//! gränssnitt. Liveinfon läser tabellen ([`parse_table`]), flödena
//! ([`parse_ovs`]) och överträdelserna i kärnloggen ([`parse_log`]);
//! [`reset_argv`] tömmer de inlärda adresserna och slår på porten igen.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::model::{Node, NodeId, NodeKind, PortSecurity, PortSecurityAction, Topology, mac_normalized};

/// Prefixet för Nätlabbs port security-tabeller i nftables.
pub const TABLE_PREFIX: &str = "natlabb_ps_";
/// Hur länge en icke-sticky adress ligger kvar utan trafik.
pub const LEARN_SECS: u32 = 300;

/// Mappen (som root) för vakternas pid-filer.
pub const RUN_DIR: &str = "/run/natlabb/ps";
/// Mappen ovanför [`RUN_DIR`], som tas bort när den blir tom.
pub const RUN_PARENT: &str = "/run/natlabb";
/// `$0` i vaktens startskript, så att `allow` känner igen det.
pub const GUARD_NAME: &str = "natlabb-ps-guard";
/// `$0` i vaktens stoppskript, så att `allow` känner igen det.
pub const STOP_NAME: &str = "natlabb-ps-stop";

/// Kakan (cookie) på Nätlabbs OpenFlow-flöden. Alla flöden har de här
/// bitarna, så att ett ombygge och nedrivningen bara rör Nätlabbs egna flöden.
pub const OVS_COOKIE: u64 = 0x4e41_544c_0000_0000;
/// Masken som matchar [`OVS_COOKIE`] i `ovs-ofctl del-flows`.
pub const OVS_COOKIE_MASK: u64 = 0xffff_ffff_0000_0000;
/// OpenFlow-tabellen där port security avgör en port.
pub const OVS_PORT_TABLE: u16 = 200;
/// OpenFlow-tabellen som släpper igenom eller släpper paketet.
pub const OVS_VERDICT_TABLE: u16 = 201;

/// nftables-tabellen för switchen med nod-id `id`.
pub fn table_name(id: NodeId) -> String {
    format!("{TABLE_PREFIX}{id}")
}

/// Katalogen för switchens vakter.
pub fn switch_dir(id: NodeId) -> String {
    format!("{RUN_DIR}/{id}")
}

/// pid-filen för vakten på porten `ifname`.
pub fn pid_path(id: NodeId, ifname: &str) -> String {
    format!("{}/{}", switch_dir(id), pid_file(ifname))
}

fn pid_file(ifname: &str) -> String {
    format!("{ifname}.pid")
}

/// Ligger `p` under [`RUN_DIR`]? Används av `allow` för pid-filerna.
pub fn path_ok(p: &str) -> bool {
    if p.contains(' ') || p.chars().any(|c| c.is_control()) {
        return false;
    }
    let Some(rest) = p.strip_prefix(RUN_DIR) else {
        return false;
    };
    if rest.is_empty() || !rest.starts_with('/') {
        return false;
    }
    !p.split('/')
        .skip(1)
        .any(|c| c.is_empty() || c == "." || c == "..")
}

/// En port i switchen med port security.
pub struct SecuredPort<'a> {
    /// Gränssnittets namn på switchen, t.ex. `v-pc1`.
    pub ifname: String,
    /// Gränssnittet ska vara uppe enligt ritningen.
    pub up: bool,
    pub cfg: &'a PortSecurity,
}

/// Portarna i `n` som har port security.
pub fn secured_ports<'a>(t: &'a Topology, n: &Node) -> Vec<SecuredPort<'a>> {
    let mut out = Vec::new();
    if !n.kind.is_switch() {
        return out;
    }
    for l in t.links_of(n.id) {
        let Some((ep, peer)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(cfg) = &ep.iface.port_security else {
            continue;
        };
        let Some(p) = t.placement(ep, peer) else {
            continue;
        };
        if p.ifname.is_empty() {
            continue;
        }
        out.push(SecuredPort {
            ifname: p.ifname,
            up: ep.iface.up,
            cfg,
        });
    }
    out
}

/// De statiska adresserna i små bokstäver, utan dubbletter. Ogiltiga
/// adresser lämnas bort (validate rapporterar dem).
fn static_macs(cfg: &PortSecurity) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in &cfg.allowed {
        if let Some(m) = mac_normalized(a)
            && !out.contains(&m)
        {
            out.push(m);
        }
    }
    out
}

/// nftables-regelverket för switchen, eller tomt när ingen port har port
/// security. Skriptet skapar tabellen om den saknas och tömmer den först, så
/// att en omstart inte dubblerar reglerna.
pub fn script(id: NodeId, ports: &[SecuredPort]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let table = table_name(id);
    let mut s = String::new();
    s.push_str(&format!("add table bridge {table}\n"));
    s.push_str(&format!("flush table bridge {table}\n"));
    s.push_str(&format!("table bridge {table} {{\n"));
    s.push_str("  chain prerouting {\n");
    s.push_str("    type filter hook prerouting priority -300; policy accept;\n");
    for (i, p) in ports.iter().enumerate() {
        s.push_str(&format!("    iifname \"{}\" jump c{i}\n", p.ifname));
    }
    s.push_str("  }\n");
    for (i, p) in ports.iter().enumerate() {
        let statics = static_macs(p.cfg);
        // Bara plats för de adresser som porten får lära sig utöver de statiska.
        let room = (p.cfg.max_macs as usize).saturating_sub(statics.len());
        if room > 0 {
            s.push_str(&format!("  set l{i} {{\n"));
            s.push_str("    type ether_addr\n");
            s.push_str(&format!("    size {room}\n"));
            if p.cfg.sticky {
                s.push_str("    flags dynamic\n");
            } else {
                s.push_str("    flags dynamic,timeout\n");
                s.push_str(&format!("    timeout {LEARN_SECS}s\n"));
            }
            s.push_str("  }\n");
        }
        s.push_str(&format!("  chain c{i} {{\n"));
        for m in &statics {
            s.push_str(&format!("    ether saddr {m} counter accept\n"));
        }
        if room > 0 {
            // Känd adress: uppdatera den (timeouten börjar om) och släpp igenom.
            // Ny adress: lär den om det finns plats, annars faller paketet vidare.
            s.push_str(&format!("    counter update @l{i} {{ ether saddr }} accept\n"));
        }
        if p.cfg.violation == PortSecurityAction::Protect {
            s.push_str("    counter drop\n");
        } else {
            s.push_str(&format!(
                "    counter log prefix \"natlabb ps {} \" drop\n",
                p.ifname
            ));
        }
        s.push_str("  }\n");
    }
    s.push_str("}\n");
    s
}

/// Kakvärdet med `tag` satt i de lägre bitarna.
fn cookie(tag: u64) -> String {
    format!("{:#x}", OVS_COOKIE | tag)
}

/// Kommandot som tar bort Nätlabbs flöden i bryggan `br` och inga andra.
///
/// Alla Nätlabbs flöden har [`OVS_COOKIE`], så en kaka med mask räcker. Det
/// tar också bort de adresser som `learn` har lagt till.
pub fn ovs_clear_argv(br: &str) -> Vec<String> {
    vec![
        "ovs-ofctl".into(),
        "del-flows".into(),
        br.to_string(),
        format!("cookie={:#x}/{:#x}", OVS_COOKIE, OVS_COOKIE_MASK),
    ]
}

fn add_flow(br: &str, flow: &str) -> Vec<String> {
    vec![
        "ovs-ofctl".into(),
        "add-flow".into(),
        br.to_string(),
        flow.to_string(),
    ]
}

/// `ovs-ofctl`-kommandona för port security i Open vSwitch-switchen `n`.
///
/// Det första kommandot tar bort Nätlabbs gamla flöden, så att ett ombygge
/// inte dubblerar dem. Sedan kommer ett ingressflöde per port, de statiska
/// adresserna, en inlärningsregel per port med plats kvar och sist
/// släpp- och normalreglerna i [`OVS_VERDICT_TABLE`].
pub fn ovs_argv(n: &Node, ports: &[SecuredPort]) -> Vec<Vec<String>> {
    if ports.is_empty() {
        return Vec::new();
    }
    let br = &n.name;
    let mut out = vec![ovs_clear_argv(br)];
    for (i, p) in ports.iter().enumerate() {
        let statics = static_macs(p.cfg);
        // Bara plats för de adresser som porten får lära sig utöver de statiska.
        let room = (p.cfg.max_macs as usize).saturating_sub(statics.len());
        // Paket från porten går till port security-tabellen och sedan vidare
        // till avgörandet, där reg0 avgör om paketet släpps igenom.
        out.push(add_flow(
            br,
            &format!(
                "cookie={},table=0,priority=200,in_port={} actions=resubmit(,{}),goto_table:{}",
                cookie(0x0100),
                p.ifname,
                OVS_PORT_TABLE,
                OVS_VERDICT_TABLE
            ),
        ));
        for m in &statics {
            out.push(add_flow(
                br,
                &format!(
                    "cookie={},table={},priority=110,in_port={},dl_src={} actions=load:1->NXM_NX_REG0[0]",
                    cookie(0x0101),
                    OVS_PORT_TABLE,
                    p.ifname,
                    m
                ),
            ));
        }
        if room > 0 {
            // sticky: ingen timeout. Annars glöms adressen efter LEARN_SECS
            // sekunder utan trafik. `limit` räknar de inlärda adresserna per
            // port (egen kaka), och `result_dst` sätter reg0[0] till 1 bara
            // när adressen fick plats.
            let timeout = if p.cfg.sticky {
                String::new()
            } else {
                format!(",idle_timeout={LEARN_SECS}")
            };
            out.push(add_flow(
                br,
                &format!(
                    "cookie={},table={},priority=50,in_port={} actions=learn(table={},priority=100,cookie={}{},limit={},in_port={},dl_src,load:1->NXM_NX_REG0[0],result_dst=NXM_NX_REG0[0])",
                    cookie(0x0102),
                    OVS_PORT_TABLE,
                    p.ifname,
                    OVS_PORT_TABLE,
                    cookie(0x1000 + i as u64),
                    timeout,
                    room,
                    p.ifname
                ),
            ));
        }
        // Överträdelsen: paketet släpps och räknas i den här portens regel.
        out.push(add_flow(
            br,
            &format!(
                "cookie={},table={},priority=100,in_port={},reg0=0 actions=drop",
                cookie(0x0103),
                OVS_VERDICT_TABLE,
                p.ifname
            ),
        ));
    }
    out.push(add_flow(
        br,
        &format!(
            "cookie={},table={},priority=0 actions=NORMAL",
            cookie(0x0103),
            OVS_VERDICT_TABLE
        ),
    ));
    out
}

/// Skriptet som startar vakten för en port. Det kopplar loss vakten (med
/// `setsid`) så att bygget går vidare direkt, och väntar på pid-filen.
pub fn guard_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: vaktar en port security-port. När kärnloggen visar en
# överträdelse (eller Open vSwitch-räknaren ökar) stängs porten av.
# Bara en port i labbets egen switch får stängas av.
mode="$1"
br="$2"
iface="$3"
pidf="$4"
# Stoppa en gammal vakt för samma port, om en finns kvar.
if [ -f "$pidf" ]; then
    old=$(cat "$pidf" 2>/dev/null)
    case "$old" in
        ""|*[!0-9]*) ;;
        *)
            kill -TERM -"$old" 2>/dev/null
            # Låt den gamla vakten hinna sluta innan den nya börjar, så att
            # en gammal loggrad inte hinner stänga porten efter en återställning.
            sleep 0.1
            ;;
    esac
    rm -f "$pidf"
fi
mkdir -p "$(dirname "$pidf")"
setsid sh -c '
mode="$1"
br="$2"
iface="$3"
pidf="$4"
echo $$ > "$pidf"
port_ok() {
    case "$mode" in
        ovs)
            [ "$(ovs-vsctl port-to-br "$iface" 2>/dev/null)" = "$br" ]
            ;;
        *)
            ip -o link show "$iface" 2>/dev/null | grep -q " master $br "
            ;;
    esac
}
shut() {
    port_ok || return 1
    ip link set "$iface" down
}
case "$mode" in
    ovs)
        stop=0
        while [ "$stop" = 0 ]; do
            # Utdata från ovs-ofctl skriver portens nummer, inte dess namn.
            port=$(ovs-vsctl get Interface "$iface" ofport 2>/dev/null)
            case "$port" in
                ""|*[!0-9]*) sleep 1 ;;
                *)
                    line=$(ovs-ofctl dump-flows "$br" 2>/dev/null | grep "table=201" | grep -E "(^|,)in_port=$port( |,)")
                    case "$line" in
                        "") sleep 1 ;;
                        *n_packets=0,*) sleep 1 ;;
                        *) shut && stop=1 || sleep 1 ;;
                    esac
                    ;;
            esac
        done
        ;;
    *)
        dmesg -W 2>/dev/null | while IFS= read -r line; do
            case "$line" in
                *"natlabb ps $iface "*) shut ;;
            esac
        done
        ;;
esac
' sh "$mode" "$br" "$iface" "$pidf" </dev/null >/dev/null 2>&1 &
i=0
while [ ! -s "$pidf" ] && [ "$i" -lt 50 ]; do
    i=$((i + 1))
    sleep 0.02
done
exit 0
"#
}

/// Skriptet som stoppar vakten (hela processgruppen) och tar bort pid-filen.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar port security-vakten.
pidf="$1"
[ -f "$pidf" ] || exit 0
pid=$(cat "$pidf" 2>/dev/null)
case "$pid" in
    ''|*[!0-9]*) ;;
    *) kill -TERM -"$pid" 2>/dev/null ;;
esac
rm -f "$pidf"
exit 0
"#
}

/// argv som startar vakten för porten `ifname` i switchen. `br` är
/// bryggans namn (switchens namn) och används av säkerhetskontrollen.
pub fn guard_argv(id: NodeId, kind: NodeKind, br: &str, ifname: &str) -> Vec<String> {
    let mode = if kind == NodeKind::OvsSwitch { "ovs" } else { "nft" };
    vec![
        "sh".into(),
        "-c".into(),
        guard_script().into(),
        GUARD_NAME.into(),
        mode.into(),
        br.into(),
        ifname.into(),
        pid_path(id, ifname),
    ]
}

/// argv som stoppar vakten för porten `ifname`.
pub fn stop_argv(id: NodeId, ifname: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        stop_script().into(),
        STOP_NAME.into(),
        pid_path(id, ifname),
    ]
}

/// Kommandona som återställer en port: tömmer de inlärda adresserna,
/// nollställer överträdelserna och slår på porten igen. `None` när porten
/// inte har port security.
pub fn reset_argv(t: &Topology, id: NodeId, ifname: &str) -> Option<Vec<Vec<String>>> {
    let n = t.node(id)?;
    if !n.kind.is_switch() {
        return None;
    }
    let ports = secured_ports(t, n);
    let index = ports.iter().position(|p| p.ifname == ifname)?;
    let mut out = match n.kind {
        NodeKind::Switch => {
            let statics = static_macs(ports[index].cfg);
            let room = (ports[index].cfg.max_macs as usize).saturating_sub(statics.len());
            let mut script = format!("reset rules bridge {}\n", table_name(id));
            if room > 0 {
                script.push_str(&format!("flush set bridge {} l{index}\n", table_name(id)));
            }
            vec![vec!["nft".to_string(), script]]
        }
        _ => ovs_argv(n, &ports),
    };
    out.push(vec![
        "ip".into(),
        "link".into(),
        "set".into(),
        ifname.into(),
        "up".into(),
    ]);
    // En vakt som redan har stängt av porten har slutat; starta den igen så
    // att en ny överträdelse stänger porten på nytt.
    if ports[index].cfg.violation == PortSecurityAction::Shutdown {
        out.push(guard_argv(id, n.kind, &n.name, ifname));
    }
    Some(out)
}

/// En inlärd MAC-adress och om den ligger kvar (sticky).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LearnedMac {
    pub mac: String,
    pub sticky: bool,
}

/// Läget för en port security-port, läst ur kärnan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PortState {
    /// Adresser porten har lärt sig (statiska adresser står i modellen).
    pub learned: Vec<LearnedMac>,
    /// Antalet överträdelser på porten.
    pub violations: u64,
}

/// Lägger till plats för port `i` och ger den.
fn at(out: &mut Vec<PortState>, i: usize) -> &mut PortState {
    while out.len() <= i {
        out.push(PortState::default());
    }
    &mut out[i]
}

/// Tolkar `nft -j list table bridge natlabb_ps_N`. Kedjan `cN` och mängden
/// `lN` hör till port nummer `N` (samma ordning som [`secured_ports`]).
pub fn parse_table(json: &str) -> Result<Vec<PortState>, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("ogiltig JSON från nft: {e}"))?;
    let items = v
        .get("nftables")
        .and_then(|x| x.as_array())
        .ok_or("nft gav ingen tabell")?;
    let mut out = Vec::new();
    for item in items {
        if let Some(set) = item.get("set") {
            let Some(i) = set
                .get("name")
                .and_then(|x| x.as_str())
                .and_then(|n| n.strip_prefix('l'))
                .and_then(|n| n.parse::<usize>().ok())
            else {
                continue;
            };
            // En mängd med timeout glömmer adresserna (dynamiska); utan
            // timeout ligger de kvar (sticky).
            let sticky = set.get("timeout").is_none();
            let mut learned: Vec<LearnedMac> = Vec::new();
            if let Some(elems) = set.get("elem").and_then(|x| x.as_array()) {
                for e in elems {
                    let mac = e.as_str().map(String::from).or_else(|| {
                        e.get("elem")
                            .and_then(|x| x.get("val"))
                            .and_then(|x| x.as_str())
                            .map(String::from)
                    });
                    if let Some(mac) = mac
                        && !learned.iter().any(|l| l.mac == mac)
                    {
                        learned.push(LearnedMac { mac, sticky });
                    }
                }
            }
            at(&mut out, i).learned = learned;
        }
        if let Some(rule) = item.get("rule") {
            let Some(i) = rule
                .get("chain")
                .and_then(|x| x.as_str())
                .and_then(|c| c.strip_prefix('c'))
                .and_then(|c| c.parse::<usize>().ok())
            else {
                continue;
            };
            let exprs = rule
                .get("expr")
                .and_then(|x| x.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            // Släppregeln är den enda regeln i kedjan med `drop`.
            if !exprs.iter().any(|e| e.get("drop").is_some()) {
                continue;
            }
            let mut packets = 0;
            for e in exprs {
                if let Some(c) = e.get("counter") {
                    packets = c.get("packets").and_then(|x| x.as_u64()).unwrap_or(0);
                }
            }
            at(&mut out, i).violations = packets;
        }
    }
    Ok(out)
}

/// Ett fält i en `ovs-ofctl dump-flows`-rad, t.ex. `in_port=v-pc1`.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    for part in line.split(',') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim() == key {
            // Det sista fältet i en rad har åtgärden efter sig (`dl_src=... actions=...`).
            return Some(v.split_whitespace().next().unwrap_or(""));
        }
    }
    None
}

/// Kakans värde i en flödesrad, om det är ett tal.
fn cookie_value(s: &str) -> Option<u64> {
    let h = s.strip_prefix("0x")?;
    if h.is_empty() || h.len() > 16 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(h, 16).ok()
}

/// argv som läser Open vSwitch-portarnas namn och nummer.
pub fn ovs_ports_argv() -> Vec<String> {
    [
        "ovs-vsctl",
        "--format=json",
        "--",
        "--columns=name,ofport",
        "list",
        "Interface",
    ]
    .map(String::from)
    .to_vec()
}

/// Tolkar `ovs-vsctl ... list Interface`: OpenFlow-portnummer -> namn.
pub fn parse_ovs_ports(json: &str) -> BTreeMap<i64, String> {
    let mut out = BTreeMap::new();
    let Ok(v) = serde_json::from_str::<Value>(json) else {
        return out;
    };
    let Some(rows) = v.get("data").and_then(|d| d.as_array()) else {
        return out;
    };
    for r in rows {
        if let (Some(n), Some(p)) = (
            r.get(0).and_then(|x| x.as_str()),
            r.get(1).and_then(|x| x.as_i64()),
        ) {
            out.insert(p, n.to_string());
        }
    }
    out
}

/// Tolkar `ovs-ofctl dump-flows BR`. `ports` översätter OpenFlow-portnummer
/// till portnamn (utdata skriver `in_port=3`, inte portens namn).
pub fn parse_ovs(text: &str, ports: &BTreeMap<i64, String>) -> BTreeMap<String, PortState> {
    let mut out: BTreeMap<String, PortState> = BTreeMap::new();
    for line in text.lines() {
        let Some(value) = field(line, "cookie").and_then(cookie_value) else {
            continue;
        };
        if value & OVS_COOKIE_MASK != OVS_COOKIE {
            continue;
        }
        let Some(port) = field(line, "in_port") else {
            continue;
        };
        let ifname = if let Ok(n) = port.parse::<i64>() {
            let Some(name) = ports.get(&n) else {
                continue;
            };
            name.clone()
        } else {
            port.to_string()
        };
        let state = out.entry(ifname).or_default();
        let low = value & !OVS_COOKIE_MASK;
        if field(line, "table") == Some("200")
            && (0x1000..=0x1fff).contains(&low)
            && let Some(mac) = field(line, "dl_src")
        {
            let sticky = field(line, "idle_timeout").is_none();
            if !state.learned.iter().any(|l| l.mac == mac) {
                state.learned.push(LearnedMac {
                    mac: mac.to_string(),
                    sticky,
                });
            }
        }
        if field(line, "table") == Some("201")
            && field(line, "priority") == Some("100")
            && let Some(n) = field(line, "n_packets").and_then(|n| n.parse().ok())
        {
            state.violations = n;
        }
    }
    out
}

/// En rad ur kärnloggen som en överträdelse har loggat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Violation {
    pub time: String,
    pub text: String,
}

/// MAC-adressen som står i en loggrad, om den finns. Det är den främmande
/// adressen som utlöste överträdelsen. nft skriver den som `MAC=` i IP-paket
/// och som `MACSRC=` i ARP-paket.
pub fn logged_mac(v: &Violation) -> Option<String> {
    v.text
        .split_whitespace()
        .find_map(|w| w.strip_prefix("MAC=").or_else(|| w.strip_prefix("MACSRC=")))
        .and_then(mac_normalized)
}

/// Tolkar `dmesg` och tar bara med Nätlabbs egna överträdelser på porten.
pub fn parse_log(text: &str, ifname: &str) -> Vec<Violation> {
    let prefix = format!("natlabb ps {ifname} ");
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix('[') else {
            continue;
        };
        let Some((time, msg)) = rest.split_once(']') else {
            continue;
        };
        let msg = msg.trim();
        if !msg.starts_with(&prefix) {
            continue;
        }
        out.push(Violation {
            time: time.trim().to_string(),
            text: msg.to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    fn lab(kind: NodeKind) -> (Topology, NodeId, NodeId, crate::model::LinkId) {
        let mut t = Topology::default();
        let sw = t.add_node(kind, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [100.0, 0.0]);
        let l = t.add_link(sw, pc);
        t.node_mut(pc).unwrap().name = "pc1".into();
        t.link_mut(l).unwrap().b.iface.name = "eth0".into();
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        (t, sw, pc, l)
    }

    #[test]
    fn tomt_utan_port_security() {
        let (t, sw, ..) = lab(NodeKind::Switch);
        let n = t.node(sw).unwrap();
        assert!(secured_ports(&t, n).is_empty());
        assert_eq!(script(sw, &secured_ports(&t, n)), "");
    }

    #[test]
    fn bada_switchtyperna() {
        for kind in [NodeKind::Switch, NodeKind::OvsSwitch] {
            let (mut t, sw, _, l) = lab(kind);
            t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity::default());
            let n = t.node(sw).unwrap();
            let ports = secured_ports(&t, n);
            assert_eq!(ports.len(), 1, "{kind:?}");
            assert!(ports[0].up);
        }
        // Ett gränssnitt som ritningen har stängt av är inte uppe.
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity::default());
        t.link_mut(l).unwrap().a.iface.up = false;
        assert!(!secured_ports(&t, t.node(sw).unwrap())[0].up);
        // Port security utanför en switch hör inte hit (validate varnar).
        let (mut t, sw, pc, l) = lab(NodeKind::OvsSwitch);
        t.link_mut(l).unwrap().b.iface.port_security = Some(PortSecurity::default());
        assert!(secured_ports(&t, t.node(pc).unwrap()).is_empty());
        assert!(secured_ports(&t, t.node(sw).unwrap()).is_empty());
    }

    #[test]
    fn statiska_och_inlarda_adresser() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 3,
            allowed: vec!["02:00:00:00:00:AA".into()],
            sticky: false,
            violation: PortSecurityAction::Restrict,
        });
        let n = t.node(sw).unwrap();
        let ports = secured_ports(&t, n);
        assert_eq!(ports.len(), 1);
        let s = script(sw, &ports);
        assert!(s.starts_with(&format!("add table bridge natlabb_ps_{sw}\n")));
        assert!(s.contains(&format!("flush table bridge natlabb_ps_{sw}")));
        // Bara plats för två inlärda adresser när en är statisk.
        assert!(s.contains("size 2"), "{s}");
        assert!(s.contains("flags dynamic,timeout"));
        assert!(s.contains("timeout 300s"));
        assert!(s.contains("ether saddr 02:00:00:00:00:aa counter accept"));
        assert!(s.contains("counter update @l0 { ether saddr } accept"));
        assert_eq!(s.matches("update @l0").count(), 1, "{s}");
        assert!(s.contains("log prefix \"natlabb ps v-pc1 \""));
    }

    #[test]
    fn sticky_ligger_kvar() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            sticky: true,
            violation: PortSecurityAction::Protect,
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let s = script(sw, &secured_ports(&t, n));
        assert!(s.contains("flags dynamic\n"), "{s}");
        assert!(!s.contains("timeout"));
        // Standardvärdet är en adress, så mängden rymmer en inlärd adress.
        assert!(s.contains("size 1"));
        // Protect varken räknar eller loggar överträdelsen särskilt.
        assert!(s.contains("    counter drop\n"));
        assert!(!s.contains("log prefix"));
    }

    #[test]
    fn full_port_lear_inte() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 1,
            allowed: vec!["02:00:00:00:00:aa".into()],
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let s = script(sw, &secured_ports(&t, n));
        assert!(!s.contains("set l0"));
        assert!(!s.contains("update @l0"));
        assert!(s.contains("ether saddr 02:00:00:00:00:aa counter accept"));
        assert!(s.contains("counter drop"));
    }

    fn ovs_lab() -> (Topology, NodeId, crate::model::LinkId) {
        let (mut t, sw, _, l) = lab(NodeKind::OvsSwitch);
        t.node_mut(sw).unwrap().name = "sw0".into();
        (t, sw, l)
    }

    #[test]
    fn ovs_tomt_utan_port_security() {
        let (t, sw, _) = ovs_lab();
        let n = t.node(sw).unwrap();
        assert!(ovs_argv(n, &secured_ports(&t, n)).is_empty());
    }

    #[test]
    fn ovs_floden_med_statisk_och_inlard_adress() {
        let (mut t, sw, l) = ovs_lab();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 3,
            allowed: vec!["02:00:00:00:00:AA".into()],
            sticky: false,
            violation: PortSecurityAction::Restrict,
        });
        let n = t.node(sw).unwrap();
        let argv = ovs_argv(n, &secured_ports(&t, n));
        let lines: Vec<String> = argv.iter().map(|a| a.join(" ")).collect();
        // Först rensas Nätlabbs gamla flöden, bara de med Nätlabbs kaka.
        assert_eq!(argv[0][0..3], ["ovs-ofctl", "del-flows", "sw0"]);
        assert!(argv[0][3].starts_with("cookie=0x4e41544c"), "{}", argv[0][3]);
        assert!(argv[0][3].ends_with("/0xffffffff00000000"), "{}", argv[0][3]);
        // Ett ingressflöde per port skickar paketen till port security-tabellen.
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",table=0,priority=200,in_port=v-pc1 ")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("actions=resubmit(,200),goto_table:201")),
            "{lines:?}"
        );
        // Den statiska adressen släpps igenom och sätter reg0.
        assert!(
            lines.iter().any(|l| l.contains(
                ",table=200,priority=110,in_port=v-pc1,dl_src=02:00:00:00:00:aa actions=load:1->NXM_NX_REG0[0]"
            )),
            "{lines:?}"
        );
        // Inlärning med plats för två adresser (tre minus den statiska).
        let learn = lines
            .iter()
            .find(|l| l.contains("learn("))
            .expect("ingen inlärningsregel");
        assert!(learn.contains("limit=2"), "{learn}");
        assert!(learn.contains("idle_timeout=300"), "{learn}");
        assert!(
            learn.contains("in_port=v-pc1,dl_src,load:1->NXM_NX_REG0[0],result_dst=NXM_NX_REG0[0]"),
            "{learn}"
        );
        // Överträdelsen släpps och räknas i portens egen regel.
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",table=201,priority=100,in_port=v-pc1,reg0=0 actions=drop")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",table=201,priority=0 actions=NORMAL")),
            "{lines:?}"
        );
        // Alla kommandon är Nätlabbs och släpps igenom säkerhetsreglerna.
        for a in &argv {
            assert!(crate::allow::check(a).is_ok(), "{a:?}");
        }
    }

    #[test]
    fn ovs_sticky_har_ingen_timeout() {
        let (mut t, sw, l) = ovs_lab();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            sticky: true,
            violation: PortSecurityAction::Protect,
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let argv = ovs_argv(n, &secured_ports(&t, n));
        let learn = argv
            .iter()
            .map(|a| a.join(" "))
            .find(|l| l.contains("learn("))
            .expect("ingen inlärningsregel");
        assert!(!learn.contains("idle_timeout"), "{learn}");
        // Standardvärdet är en adress, så det finns plats för en inlärd adress.
        assert!(learn.contains("limit=1"), "{learn}");
    }

    #[test]
    fn ovs_full_port_lear_inte() {
        let (mut t, sw, l) = ovs_lab();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 1,
            allowed: vec!["02:00:00:00:00:aa".into()],
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let argv = ovs_argv(n, &secured_ports(&t, n));
        let lines: Vec<String> = argv.iter().map(|a| a.join(" ")).collect();
        assert!(!lines.iter().any(|l| l.contains("learn(")), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("dl_src=02:00:00:00:00:aa")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("actions=drop")), "{lines:?}");
    }

    #[test]
    fn vakten_startar_och_stoppar_en_port() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.node_mut(sw).unwrap().name = "pssw".into();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let ports = secured_ports(&t, n);
        let a = guard_argv(sw, NodeKind::Switch, &n.name, &ports[0].ifname);
        assert_eq!(&a[..5], ["sh", "-c", guard_script(), GUARD_NAME, "nft"]);
        assert_eq!(a[5], "pssw");
        assert_eq!(a[6], ports[0].ifname);
        assert_eq!(a[7], pid_path(sw, &ports[0].ifname));
        assert!(a[7].starts_with(RUN_DIR) && a[7].ends_with(".pid"));
        // Skriptet kopplar loss vakten och kontrollerar att porten hör till
        // labbets switch innan den stängs av.
        assert!(guard_script().contains("setsid"));
        assert!(guard_script().contains("master $br"));
        assert!(guard_script().contains("port-to-br"));
        assert!(guard_script().contains("ip link set \"$iface\" down"));
        // Det inre skriptet ligger inom enkla citattecken i det yttre, så det
        // får inte innehålla ett eget enkelt citattecken (då klipps det av).
        let inner = guard_script()
            .split("setsid sh -c '")
            .nth(1)
            .expect("inget inre skript");
        let inner = inner
            .split("' sh \"")
            .next()
            .expect("inre skriptet tar inte slut");
        assert!(!inner.contains('\''), "inre skriptet har ett enkelt citattecken");
        let stop = stop_argv(sw, &ports[0].ifname);
        assert_eq!(&stop[..4], ["sh", "-c", stop_script(), STOP_NAME]);
        assert!(stop_script().contains("kill -TERM -\"$pid\""));
        // Bara Nätlabbs egna pid-filer godtas.
        assert!(path_ok(&pid_path(sw, "v-pc1")));
        assert!(!path_ok("/run/natlabb/ps/../etc/passwd"));
        assert!(!path_ok("/etc/passwd"));
        assert!(!path_ok(&format!("{RUN_DIR}/1/x y.pid")));
    }

    #[test]
    fn vaktens_kommandon_ar_tillatna() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.node_mut(sw).unwrap().name = "pssw".into();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let ports = secured_ports(&t, n);
        let g = guard_argv(sw, NodeKind::Switch, &n.name, &ports[0].ifname);
        assert!(crate::allow::check(&g).is_ok(), "{g:?}");
        let s = stop_argv(sw, &ports[0].ifname);
        assert!(crate::allow::check(&s).is_ok(), "{s:?}");
        for a in reset_argv(&t, sw, &ports[0].ifname).unwrap() {
            assert!(crate::allow::check(&a).is_ok(), "{a:?}");
        }
    }

    #[test]
    fn aterstall_tommer_och_slar_pa() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 3,
            allowed: vec!["02:00:00:00:00:aa".into()],
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let ifname = secured_ports(&t, n)[0].ifname.clone();
        let br = n.name.clone();
        let cmds = reset_argv(&t, sw, &ifname).unwrap();
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0][0], "nft");
        assert!(cmds[0][1].contains(&format!("reset rules bridge {}", table_name(sw))));
        assert!(cmds[0][1].contains(&format!("flush set bridge {} l0", table_name(sw))));
        assert_eq!(
            cmds[1],
            ["ip", "link", "set", "v-pc1", "up"].map(String::from).to_vec()
        );
        // Vakten har slutat när den stängde av porten, så den startas igen.
        assert_eq!(cmds[2], guard_argv(sw, NodeKind::Switch, &br, &ifname));

        // Utan plats för inlärda adresser finns ingen mängd att tömma.
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 1,
            allowed: vec!["02:00:00:00:00:aa".into()],
            ..PortSecurity::default()
        });
        let cmds = reset_argv(&t, sw, &ifname).unwrap();
        assert_eq!(cmds.len(), 2);
        assert!(!cmds[0][1].contains("flush set"));
    }

    #[test]
    fn tolkar_nft_tabellen() {
        // Verklig utdata från `nft -j list table bridge` med en känd och en
        // inlärd adress samt en överträdelse.
        let json = r#"{"nftables": [
            {"table": {"family": "bridge", "name": "natlabb_ps_7"}},
            {"set": {"family": "bridge", "name": "l0", "table": "natlabb_ps_7",
                     "flags": ["timeout", "dynamic"], "timeout": 300,
                     "elem": [{"elem": {"val": "02:00:00:00:00:bb", "expires": 299}}]}},
            {"set": {"family": "bridge", "name": "l1", "table": "natlabb_ps_7",
                     "flags": ["dynamic"], "elem": ["02:00:00:00:00:cc"]}},
            {"chain": {"family": "bridge", "table": "natlabb_ps_7", "name": "c0"}},
            {"rule": {"table": "natlabb_ps_7", "chain": "c0", "expr": [
                {"counter": {"packets": 4, "bytes": 240}}, {"drop": null}]}},
            {"rule": {"table": "natlabb_ps_7", "chain": "c0", "expr": [
                {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}
        ]}"#;
        let st = parse_table(json).unwrap();
        assert_eq!(st.len(), 2);
        assert_eq!(
            st[0].learned,
            vec![LearnedMac {
                mac: "02:00:00:00:00:bb".into(),
                sticky: false
            }]
        );
        assert_eq!(
            st[1].learned,
            vec![LearnedMac {
                mac: "02:00:00:00:00:cc".into(),
                sticky: true
            }]
        );
        // Räknaren hör till släppregeln, inte till den som släpper igenom.
        assert_eq!(st[0].violations, 4);
        assert_eq!(st[1].violations, 0);
        assert!(parse_table("inte json").is_err());
        assert!(parse_table("{}").is_err());
    }

    #[test]
    fn tolkar_ovs_flodena() {
        let text = "NXST_FLOW reply (xid=0x4):
 cookie=0x0, duration=0.021s, table=0, n_packets=0, n_bytes=0, priority=0 actions=NORMAL
 cookie=0x4e41544c00001000, duration=1.0s, table=200, n_packets=3, n_bytes=0, idle_timeout=300, priority=100,in_port=v-pc1,dl_src=02:00:00:00:00:bb actions=load:0x1->NXM_NX_REG0[0]
 cookie=0x4e41544c00001001, duration=1.0s, table=200, n_packets=3, n_bytes=0, priority=100,in_port=v-pc2,dl_src=02:00:00:00:00:cc actions=load:0x1->NXM_NX_REG0[0]
 cookie=0x4e41544c00000103, duration=1.0s, table=201, n_packets=7, n_bytes=0, priority=100,in_port=v-pc1,reg0=0 actions=drop";
        let st = parse_ovs(text, &BTreeMap::new());
        assert_eq!(
            st["v-pc1"].learned,
            vec![LearnedMac {
                mac: "02:00:00:00:00:bb".into(),
                sticky: false
            }]
        );
        assert_eq!(st["v-pc1"].violations, 7);
        assert_eq!(
            st["v-pc2"].learned,
            vec![LearnedMac {
                mac: "02:00:00:00:00:cc".into(),
                sticky: true
            }]
        );
        assert_eq!(st["v-pc2"].violations, 0);

        // Verklig utdata skriver portnummer; portlistan ger namnet.
        let ports = parse_ovs_ports(r#"{"data":[["v-pc1",3],["sw0",65534]],"headings":["name","ofport"]}"#);
        assert_eq!(ports.get(&3).map(String::as_str), Some("v-pc1"));
        let num = " cookie=0x4e41544c00001000, duration=1.0s, table=200, n_packets=1, n_bytes=0, idle_timeout=300, priority=100,in_port=3,dl_src=02:00:00:00:00:bb actions=load:0x1->NXM_NX_REG0[0]\n\
                   cookie=0x4e41544c00000103, duration=1.0s, table=201, n_packets=5, n_bytes=0, priority=100,reg0=0,in_port=3 actions=drop";
        let st = parse_ovs(num, &ports);
        assert_eq!(st["v-pc1"].violations, 5);
        assert_eq!(st["v-pc1"].learned.len(), 1);
    }

    #[test]
    fn tolkar_overtradelserna_i_karnloggen() {
        let text = "[ 1102.051833] natlabb ps v-pc1 IN=ps-a OUT=ps-b MAC=02:00:00:00:00:99\n\
                    [ 1102.060000] natlabb ps v-pc2 IN=ps-b OUT=ps-a MAC=02:00:00:00:00:98\n\
                    [ 1102.070000] natlabb regel 1 IN=x\n\
                    natlabb ps v-pc1 utan tid\n";
        let v = parse_log(text, "v-pc1");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].time, "1102.051833");
        assert!(v[0].text.starts_with("natlabb ps v-pc1 "));
        assert!(parse_log("", "v-pc1").is_empty());
        // Den främmande adressen står i loggraden (nft skriver den med versaler).
        assert_eq!(logged_mac(&v[0]).as_deref(), Some("02:00:00:00:00:99"));
        assert_eq!(
            logged_mac(&Violation {
                time: "1".into(),
                text: "natlabb ps v-pc1 IN=a OUT=b ARP MACSRC=02:00:00:00:00:AA".into(),
            })
            .as_deref(),
            Some("02:00:00:00:00:aa")
        );
        assert_eq!(
            logged_mac(&Violation {
                time: "1".into(),
                text: "mac=02:00:00:00:00:99".into(),
            }),
            None
        );
    }
}
