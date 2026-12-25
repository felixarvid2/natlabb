//! LACP mot två switchar (MLAG): det som gör att två switchar (Linuxbryggor,
//! Open vSwitch eller en av varje) uppträder som en för enheten med bondet
//! (grupperna finns i [`crate::bond`]).
//!
//! - Switcharnas bond får samma `ad_actor_system` och `ad_user_port_key`, så
//!   att enheten samlar alla sina kablar i en aggregator.
//! - Porten mot den andra switchen lär sig inga MAC-adresser. Annars skulle
//!   enhetens adress flytta mellan den porten och porten mot enheten.
//! - En ram som kommit från den andra switchen får inte gå ut till enheten så
//!   länge den andra switchen själv når den, annars kommer den fram två gånger
//!   (eller tillbaka till avsändaren). En nftables-tabell per switch
//!   (`bridge natlabb_mlag_<id>`) kastar sådana ramar för paren (port mot
//!   andra switchen, port mot enheten) i mängden `up`.
//! - En fast vaktslinga per switch håller mängden lika med de par där den andra
//!   switchens bond verkligen bär trafik (bryggan uppe, bondet har länk och en
//!   port i läget distributing), fem gånger i sekunden.
//!
//! I Open vSwitch:
//!
//! - Bond-porten (med en enda kabel en vanlig port) kör LACP med
//!   `lacp-system-id` och `lacp-aggregation-key` som ger samma identitet, och
//!   ett eget `lacp-port-id` per kabel. `lacp-system-priority` sätts också:
//!   annars ger Open vSwitch ett bond en annan prioritet än en ensam port, och
//!   enheten får två aggregat.
//! - Open vSwitch kan inte sålla bort en utport i sina flöden. Filtret är
//!   därför en nftables-tabell (`netdev natlabb_mlag_<id>`): ramar märks när de
//!   kommer in från den andra switchen (`meta mark`, som följer med genom
//!   datavägen i kärnan) och kastas när de är på väg ut till enheten. I
//!   användarläge försvinner märket, så där går det inte att bygga.
//! - Open vSwitch kan inte heller stänga av inlärningen på en port. Vakten
//!   lägger därför in enhetens MAC-adress som fast post på switchens egen port
//!   (`ovs-appctl fdb/add`) så länge den bär trafik, och tar bort den när den
//!   inte gör det. Enhetens bond får därför en fast MAC-adress, och enheten
//!   måste ha bara den (inte en switch eller en värd med bryggad nätport).
//!
//! Felriktningar. Kablarna kan aldrig ge en storm: enheten skickar aldrig
//! vidare en ram mellan kablarna i sitt eget bond.
//!
//! - Filtret kvar fast den andra sidan är nere skulle ge ett svart hål. Därför
//!   har posterna en livstid ([`LEASE_SECS`]): dör vaktslingan släpps trafiken
//!   igenom. När den stoppas tömmer den mängden.
//! - Filtret borta fast båda sidor är uppe (slingan död, eller de par
//!   tiondelar innan den sett att en kabel kommit tillbaka) ger dubbla ramar
//!   till enheten, aldrig en loop.
//!
//! Kabeln mellan switcharna går av. Utan den är nätet delat: var switch når
//! bara det som sitter på den själv. Switchen med högst id (i gruppen) stänger
//! därför sina portar mot enheten, så att den använder den andra, och öppnar dem
//! först när kabeln är tillbaka och filtret ligger på plats. Det görs bara så
//! länge den andra switchen själv når enheten (bryggan uppe och bondet eller
//! porten med länk, i LACP en port i läget distributing); är den död blir
//! portarna kvar. Samma vaktslinga gör det, per enhet för sig, i LACP och
//! aktiv/reserv. Följden: datorer som bara sitter på den stängda switchen når
//! inte enheten så länge kabeln är av.
//!
//! - Stängningen kräver att läget varat en sekund, så att en switch som dör
//!   (och tar kabeln med sig) inte räknas som en avbruten kabel.
//! - En port skrivs i `closed` i vaktens katalog innan den stängs och tas bort
//!   efter att den öppnats. Vakten öppnar allt i filen när den avslutas,
//!   stoppskriptet gör det om den dödats (`kill -9`), och en ny vakt tar över
//!   filen och öppnar när det går. Utan någon av dem ligger portarna kvar nere
//!   tills nätet rivs eller byggs om.
//! - Stoppas vakten medan kabeln är av öppnas portarna, och nätet är delat
//!   som utan hanteringen.
//!
//! I aktiv/reserv behövs inget filter: enheten kastar allt som kommer på
//! reservkabeln.

use crate::bond::{self, BondMode, Group};
use crate::model::{LinkId, NodeId, NodeKind, Topology, VlanMode};

/// Mappen (som root) för vakternas pid-filer.
pub const RUN_DIR: &str = "/run/natlabb/mlag";
/// Prefixet för nftables-tabellerna.
pub const TABLE_PREFIX: &str = "natlabb_mlag_";
/// `$0` i skripten, så att `allow` känner igen dem.
pub const WATCH_NAME: &str = "natlabb-mlag-watch";
pub const STOP_NAME: &str = "natlabb-mlag-stop";
/// Så länge ett par spärras utan att vaktslingan förnyar det.
pub const LEASE_SECS: u32 = 10;

/// En port mot enheten på en switch, och vad som avgör om den spärras.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    /// Porten mot den andra switchen.
    pub peer: String,
    /// Porten mot enheten: bondet i en Linuxbrygga, ett gränssnitt i Open
    /// vSwitch.
    pub member: String,
    /// Den andra switchens bond mot enheten (`ovs=PORT/DEV+DEV` i Open
    /// vSwitch), och dess brygga.
    pub other_bond: String,
    pub other_bridge: String,
}

/// Hur man ser att den andra switchen når enheten.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Serves {
    /// LACP: dess bond bär trafik.
    Bond(String),
    /// Aktiv/reserv: någon av dess portar har länk.
    Ports(Vec<String>),
}

/// En grupp sedd från switchen med högst id: det den stänger när kabeln till
/// den andra switchen är av.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standby {
    /// Switchens ändar av kablarna till den andra switchen.
    pub peers: Vec<String>,
    /// Switchens portar mot enheten.
    pub mine: Vec<String>,
    pub other_bridge: String,
    pub other: Serves,
}

/// Enhetens MAC-adress som fast post i en Open vSwitch, så länge switchens
/// egen port bär trafik.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fdb {
    pub bridge: String,
    /// Switchens port (`ovs=PORT/DEV+DEV`).
    pub own: String,
    /// Gränssnittet posten pekar ut.
    pub dev: String,
    pub mac: String,
    pub vlans: Vec<u16>,
}

/// Vaktslingan för en switch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watcher {
    pub id: NodeId,
    /// Är switchen en Open vSwitch?
    pub ovs: bool,
    pub pairs: Vec<Pair>,
    pub standby: Vec<Standby>,
    pub fdb: Vec<Fdb>,
}

/// Grupperna som behöver filtret: LACP mot två switchar.
fn lacp_groups(t: &Topology) -> Vec<Group> {
    bond::groups(t)
        .into_iter()
        .filter(|g| g.second.is_some() && g.mode == BondMode::Lacp)
        .collect()
}

/// Gruppens delade LACP-identitet: samma på båda switcharna.
pub fn system_mac(g: &Group) -> String {
    let [a, b] = g.primary().to_be_bytes()[2..] else {
        unreachable!()
    };
    let s = (g.b.min(g.second.unwrap_or(g.b)) % 256) as u8;
    format!("02:4e:4c:{s:02x}:{a:02x}:{b:02x}")
}

/// `ad_user_port_key` (0 till 1023).
pub fn port_key(g: &Group) -> u32 {
    g.primary() % 1023 + 1
}

/// Portarna mot varandra på kablarna mellan `a` och `b`, sett från `a`.
pub fn peer_ports(t: &Topology, a: NodeId, b: NodeId) -> Vec<String> {
    let logical = bond::logical(t);
    logical
        .links
        .iter()
        .filter(|l| l.other(a) == b && l.ends_for(a).is_some())
        .filter_map(|l| {
            let (me, peer) = l.ends_for(a)?;
            logical.placement(me, peer).map(|p| p.ifname)
        })
        .collect()
}

fn is_ovs(t: &Topology, id: NodeId) -> bool {
    bond::is_ovs(t, id)
}

/// Enhetens MAC-adress på bondet, när någon av switcharna är en Open vSwitch.
pub fn host_mac(t: &Topology, g: &Group) -> Option<String> {
    let second = g.second?;
    if g.mode != BondMode::Lacp || !(is_ovs(t, g.b) || is_ovs(t, second)) {
        return None;
    }
    let [a, b] = g.primary().to_be_bytes()[2..] else {
        unreachable!()
    };
    let h = (g.a % 256) as u8;
    Some(format!("02:4e:48:{h:02x}:{a:02x}:{b:02x}"))
}

/// `lacp-aggregation-key` i Open vSwitch: samma nyckel som en Linuxbrygga får
/// av `ad_user_port_key` ([`port_key`]) på en veth-port (10 Gbit/s, full
/// duplex), så att en av varje går att blanda.
pub fn ovs_key(g: &Group) -> u32 {
    port_key(g) * 64 + 15
}

/// Namnet på switchens port mot enheten i Open vSwitch: bondet, eller med en
/// enda kabel gränssnittet självt (`add-bond` kräver två).
pub fn ovs_port_name(t: &Topology, g: &Group, sw: NodeId) -> Option<String> {
    let first = *bond::links_to(t, g, sw).first()?;
    Some(match &bond::members(t, g, sw)[..] {
        [(dev, _)] => dev.clone(),
        _ => bond::iface_name(t, sw, first),
    })
}

/// Porten och dess inkopplade gränssnitt.
fn ovs_port(t: &Topology, g: &Group, sw: NodeId) -> Option<(String, Vec<String>)> {
    let devs = devices(t, sw, bond::links_to(t, g, sw).into_iter());
    Some((ovs_port_name(t, g, sw)?, devs))
}

/// Det som visar att switchen `sw` når enheten i LACP.
fn lacp_spec(t: &Topology, g: &Group, sw: NodeId) -> Option<String> {
    if is_ovs(t, sw) {
        let (port, devs) = ovs_port(t, g, sw)?;
        (!devs.is_empty()).then(|| format!("ovs={port}/{}", devs.join("+")))
    } else {
        let first = *bond::links_to(t, g, sw).first()?;
        Some(bond::iface_name(t, sw, first))
    }
}

/// VLAN:en som en port i Open vSwitch kan bära (0 = otaggat).
fn port_vlans(t: &Topology, g: &Group, sw: NodeId) -> Vec<u16> {
    let vlan = bond::links_to(t, g, sw)
        .first()
        .and_then(|id| t.link(*id)?.ends_for(sw))
        .map(|e| e.0.iface.vlan.clone())
        .unwrap_or_default();
    match vlan {
        VlanMode::Access(v) => vec![v],
        VlanMode::Trunk(ids) if !ids.is_empty() => ids,
        _ => {
            let mut all = std::collections::BTreeSet::from([0]);
            for i in t.links.iter().flat_map(|l| [&l.a.iface, &l.b.iface]) {
                match &i.vlan {
                    VlanMode::Access(v) => {
                        all.insert(*v);
                    }
                    VlanMode::Trunk(ids) => all.extend(ids.iter().copied()),
                    VlanMode::None => {}
                }
                all.extend(i.vlans.iter().map(|v| v.vid));
            }
            all.into_iter().collect()
        }
    }
}

/// Fasta poster som behövs i Open vSwitch-switcharna.
fn fdbs(t: &Topology) -> Vec<(NodeId, Fdb)> {
    let mut out = Vec::new();
    for g in lacp_groups(t) {
        let (Some(second), Some(mac)) = (g.second, host_mac(t, &g)) else {
            continue;
        };
        for sw in [g.b, second] {
            let Some(n) = t.node(sw).filter(|n| n.kind == NodeKind::OvsSwitch) else {
                continue;
            };
            let Some((port, devs)) = ovs_port(t, &g, sw) else {
                continue;
            };
            let Some(dev) = devs.first().cloned() else {
                continue;
            };
            out.push((
                sw,
                Fdb {
                    bridge: n.name.clone(),
                    own: format!("ovs={port}/{}", devs.join("+")),
                    dev,
                    mac: mac.clone(),
                    vlans: port_vlans(t, &g, sw),
                },
            ));
        }
    }
    out
}

/// Switcharna som behöver filtret, med sina par.
pub fn guards(t: &Topology) -> Vec<(NodeId, Vec<Pair>)> {
    let mut out: std::collections::BTreeMap<NodeId, Vec<Pair>> = Default::default();
    for g in lacp_groups(t) {
        let Some(second) = g.second else { continue };
        for (me, other) in [(g.b, second), (second, g.b)] {
            let (Some(n), Some(o)) = (t.node(me), t.node(other)) else {
                continue;
            };
            if !n.kind.is_switch() || !o.kind.is_switch() {
                continue;
            }
            let Some(other_bond) = lacp_spec(t, &g, other) else {
                continue;
            };
            let (members, peers) = if n.kind == NodeKind::OvsSwitch {
                (
                    devices(t, me, bond::links_to(t, &g, me).into_iter()),
                    devices(t, me, direct(t, me, other)),
                )
            } else {
                let Some(member) = lacp_spec(t, &g, me) else {
                    continue;
                };
                (vec![member], peer_ports(t, me, other))
            };
            for peer in &peers {
                for member in &members {
                    out.entry(me).or_default().push(Pair {
                        peer: peer.clone(),
                        member: member.clone(),
                        other_bond: other_bond.clone(),
                        other_bridge: o.name.clone(),
                    });
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Gränssnitten på `node` för de av `links` som är påslagna i båda ändar.
fn devices(t: &Topology, node: NodeId, links: impl Iterator<Item = LinkId>) -> Vec<String> {
    links
        .filter_map(|id| {
            let (me, peer) = t.link(id)?.ends_for(node)?;
            (me.iface.up && peer.iface.up).then(|| t.placement(me, peer))?
        })
        .map(|p| p.ifname)
        .collect()
}

/// Kablarna direkt mellan switcharna `a` och `b`.
fn direct(t: &Topology, a: NodeId, b: NodeId) -> impl Iterator<Item = LinkId> + '_ {
    t.links
        .iter()
        .filter(move |k| k.ends_for(a).is_some() && k.other(a) == b)
        .map(|k| k.id)
}

/// Vad switchen med högst id i varje grupp stänger när kabeln mellan dem går av.
fn standbys(t: &Topology) -> Vec<(NodeId, Standby)> {
    let mut out = Vec::new();
    for g in bond::groups(t) {
        let Some(second) = g.second else { continue };
        let (low, high) = (g.b.min(second), g.b.max(second));
        let (Some(l), Some(h)) = (t.node(low), t.node(high)) else {
            continue;
        };
        if !l.kind.is_switch() || !h.kind.is_switch() {
            continue;
        }
        let peers = devices(t, high, direct(t, high, low));
        let mine = devices(t, high, bond::links_to(t, &g, high).into_iter());
        let other = match g.mode {
            BondMode::Lacp => match lacp_spec(t, &g, low) {
                Some(spec) => Serves::Bond(spec),
                None => continue,
            },
            BondMode::ActiveBackup => Serves::Ports(devices(t, low, bond::links_to(t, &g, low).into_iter())),
        };
        if peers.is_empty() || mine.is_empty() || matches!(&other, Serves::Ports(p) if p.is_empty()) {
            continue;
        }
        out.push((
            high,
            Standby {
                peers,
                mine,
                other_bridge: l.name.clone(),
                other,
            },
        ));
    }
    out
}

/// Vaktslingorna, en per switch som behöver en.
pub fn watchers(t: &Topology) -> Vec<Watcher> {
    let mut out: std::collections::BTreeMap<NodeId, Watcher> = Default::default();
    let empty = |id| Watcher {
        id,
        ovs: is_ovs(t, id),
        pairs: Vec::new(),
        standby: Vec::new(),
        fdb: Vec::new(),
    };
    for (id, pairs) in guards(t) {
        out.entry(id).or_insert_with(|| empty(id)).pairs = pairs;
    }
    for (id, s) in standbys(t) {
        out.entry(id).or_insert_with(|| empty(id)).standby.push(s);
    }
    for (id, f) in fdbs(t) {
        out.entry(id).or_insert_with(|| empty(id)).fdb.push(f);
    }
    out.into_values().collect()
}

/// Portarna som inte ska lära sig adresser: (switch, port).
pub fn learning_ports(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out: Vec<(NodeId, String)> = guards(t)
        .into_iter()
        .filter(|(n, _)| !is_ovs(t, *n))
        .flat_map(|(n, pairs)| pairs.into_iter().map(move |p| (n, p.peer)))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Allt i ritningen som påverkar filtren.
pub fn signature(t: &Topology) -> String {
    format!("{:?}", watchers(t))
}

pub fn table_name(id: NodeId) -> String {
    format!("{TABLE_PREFIX}{id}")
}

pub fn switch_dir(id: NodeId) -> String {
    format!("{RUN_DIR}/s{id}")
}

/// Är `d` en katalog som [`switch_dir`] ger?
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix("/s"))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Regelverket för en switch. Alla par spärras från början; vaktslingan tar
/// över innan livstiden gått ut.
pub fn script(id: NodeId, pairs: &[(String, String)]) -> String {
    let table = table_name(id);
    let elements: Vec<String> = pairs
        .iter()
        .map(|(peer, member)| format!("\"{peer}\" . \"{member}\" timeout {LEASE_SECS}s"))
        .collect();
    format!(
        "add table bridge {table}\n\
         delete table bridge {table}\n\
         table bridge {table} {{\n\
         \x20 set up {{\n\
         \x20   type ifname . ifname\n\
         \x20   flags timeout\n\
         \x20   elements = {{ {} }}\n\
         \x20 }}\n\
         \x20 chain forward {{\n\
         \x20   type filter hook forward priority -350; policy accept;\n\
         \x20   iifname . oifname @up counter drop\n\
         \x20 }}\n\
         }}\n",
        elements.join(", ")
    )
}

/// Märket på ramar från den andra switchen (i Open vSwitch).
const MARK: u32 = 0x4e4c_0000;

/// Regelverket för en Open vSwitch: `peers` märks på väg in och `members`
/// kastar märkta ramar så länge de finns i mängden `up`.
pub fn ovs_script(id: NodeId, peers: &[String], members: &[String]) -> String {
    let table = table_name(id);
    let elements: Vec<String> = members
        .iter()
        .map(|m| format!("\"{m}\" timeout {LEASE_SECS}s"))
        .collect();
    let mut s = format!(
        "add table netdev {table}\n\
         delete table netdev {table}\n\
         table netdev {table} {{\n\
         \x20 set up {{\n\
         \x20   type ifname\n\
         \x20   flags timeout\n\
         \x20   elements = {{ {} }}\n\
         \x20 }}\n",
        elements.join(", ")
    );
    for (i, p) in peers.iter().enumerate() {
        s += &format!(
            "\x20 chain peer{i} {{\n\
             \x20   type filter hook ingress device \"{p}\" priority -500; policy accept;\n\
             \x20   meta mark set {MARK:#x}\n\
             \x20 }}\n"
        );
    }
    for (i, m) in members.iter().enumerate() {
        s += &format!(
            "\x20 chain member{i} {{\n\
             \x20   type filter hook egress device \"{m}\" priority 0; policy accept;\n\
             \x20   meta mark {MARK:#x} oifname @up counter drop\n\
             \x20 }}\n"
        );
    }
    s + "}\n"
}

/// Regelverket för en switchs par.
pub fn guard_script(id: NodeId, ovs: bool, pairs: &[Pair]) -> String {
    let unique = |f: fn(&Pair) -> &String| {
        let mut v: Vec<String> = pairs.iter().map(|p| f(p).clone()).collect();
        v.sort();
        v.dedup();
        v
    };
    if ovs {
        ovs_script(id, &unique(|p| &p.peer), &unique(|p| &p.member))
    } else {
        let pairs: Vec<_> = pairs.iter().map(|p| (p.peer.clone(), p.member.clone())).collect();
        script(id, &pairs)
    }
}

/// Gränssnitten i ett regelverk från [`ovs_script`], om texten är exakt ett
/// sådant. `allow` tillåter bara dem i datorns namnrymd.
pub fn parse_ovs_script(text: &str) -> Option<Vec<String>> {
    let id: NodeId = text
        .lines()
        .next()?
        .strip_prefix("add table netdev ")?
        .strip_prefix(TABLE_PREFIX)?
        .parse()
        .ok()?;
    let devs = |hook: &str| -> Vec<String> {
        text.lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix(&format!("type filter hook {hook} device \""))?
                    .split_once('"')
                    .map(|x| x.0.to_string())
            })
            .collect()
    };
    let (peers, members) = (devs("ingress"), devs("egress"));
    let ok = peers.iter().chain(&members).all(|d| crate::dot1x::iface_ok(d));
    (ok && ovs_script(id, &peers, &members) == text).then(|| peers.into_iter().chain(members).collect())
}

/// Paren i ett regelverk från [`script`], om texten är exakt ett sådant.
/// `allow` tillåter bara dem i datorns namnrymd.
pub fn parse_script(text: &str) -> Option<Vec<(String, String)>> {
    let id: NodeId = text
        .lines()
        .next()?
        .strip_prefix("add table bridge ")?
        .strip_prefix(TABLE_PREFIX)?
        .parse()
        .ok()?;
    let list = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("elements = { "))?
        .strip_suffix(" }")?;
    let pairs = list
        .split(", ")
        .map(|e| {
            let e = e.strip_suffix(&format!(" timeout {LEASE_SECS}s"))?;
            let (a, b) = e.strip_prefix('"')?.strip_suffix('"')?.split_once("\" . \"")?;
            (crate::dot1x::iface_ok(a) && crate::dot1x::iface_ok(b)).then(|| (a.to_string(), b.to_string()))
        })
        .collect::<Option<Vec<_>>>()?;
    (script(id, &pairs) == text).then_some(pairs)
}

/// Startar vaktslingan för en switch och väntar på pid-filen. `$1` är
/// katalogen, `$2` tabellen (`netdev/...` för en Open vSwitch) och resten par
/// (`peer,member,bond,brygga`), grupper att stänga
/// (`standby:peers:egna:brygga:bond=NAMN` eller `ports=...`) och fasta poster
/// (`fdb,brygga,ovs=PORT/DEV,DEV,MAC,vlan`). Listor skrivs med `+`, och ett
/// bond i Open vSwitch som `ovs=PORT/DEV+DEV`.
pub fn watch_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: spärrar mot dubbla ramar i en MLAG-switch så länge den andra switchen
# når enheten, och stänger portarna mot enheten när kabeln mellan dem är av.
d="$1"
mkdir -p "$d"
if [ -f "$d/watch.pid" ]; then
    old=$(cat "$d/watch.pid" 2>/dev/null)
    case "$old" in
        ""|*[!0-9]*) ;;
        *) kill -TERM -"$old" 2>/dev/null; sleep 0.1 ;;
    esac
    rm -f "$d/watch.pid"
fi
setsid sh -c '
d="$1"
table="$2"
family=bridge
case "$table" in
    netdev/*) family=netdev; table=${table#netdev/} ;;
esac
shift 2
echo $$ > "$d/watch.pid"
carrier() {
    c=0
    read -r c 2>/dev/null < "/sys/class/net/$1/carrier" || return 1
    [ "$c" = 1 ]
}
bridge_up() {
    f=0
    read -r f 2>/dev/null < "/sys/class/net/$1/flags" || return 1
    [ $((f & 1)) = 1 ]
}
# Bär switchens bond $1 i bryggan $2 trafik? 32 är LACP-läget distributing.
carries() {
    case "$1" in
        ovs=*)
            port=${1#ovs=}
            bridge_up "$2" && any_carrier "${port#*/}" || return 1
            case "$lacp_ok" in
                *" ${port%%/*} "*) return 0 ;;
            esac
            return 1
            ;;
    esac
    bridge_up "$2" && carrier "$1" || return 1
    slaves=""
    read -r slaves 2>/dev/null < "/sys/class/net/$1/bonding/slaves" || return 1
    for s in $slaves; do
        carrier "$s" || continue
        st=0
        read -r st 2>/dev/null < "/sys/class/net/$s/bonding_slave/ad_actor_oper_port_state" || continue
        [ $((st & 32)) != 0 ] && return 0
    done
    return 1
}
# Har något av gränssnitten i listan $1 (med + emellan) länk?
any_carrier() {
    old=$IFS
    IFS=+
    set -- $1
    IFS=$old
    for x; do
        carrier "$x" && return 0
    done
    return 1
}
# Når den andra switchen enheten? $1 är dess brygga, $2 bond=NAMN eller ports=LISTA.
serves() {
    case "$2" in
        bond=*) carries "${2#bond=}" "$1" ;;
        ovs=*) carries "$2" "$1" ;;
        *) bridge_up "$1" && any_carrier "${2#ports=}" ;;
    esac
}
# Portarna vakten stängt, även av en tidigare vakt som dött.
closed=" "
if [ -f "$d/closed" ]; then
    while read -r x; do
        closed="$closed$x "
    done < "$d/closed"
fi
save() {
    if [ "$closed" = " " ]; then
        rm -f "$d/closed"
    else
        printf "%s\n" $closed > "$d/closed"
    fi
}
# $1 är up eller down, $2 portarna med + emellan.
set_ports() {
    old=$IFS
    IFS=+
    set -- "$1" $2
    IFS=$old
    state=$1
    shift
    for x; do
        case "$closed" in
            *" $x "*) ;;
            *) [ "$state" = up ] || closed="$closed$x " ;;
        esac
    done
    # Skrivs före stängningen och efter öppningen.
    [ "$state" = up ] || save
    for x; do
        ip link set "$x" "$state" 2>/dev/null
        [ "$state" = down ] || { before=${closed%% $x *}; after=${closed#* $x }; [ "$before" = "$closed" ] || closed="$before $after"; }
    done
    save
}
pairs=0
for p in "$@"; do
    case "$p" in
        standby:*|fdb,*) ;;
        *) pairs=1 ;;
    esac
done
# Fasta poster: $1 är add eller del, $2 bryggan, $3 gränssnittet, $4 MAC, $5 VLAN.
fdb() {
    old=$IFS
    IFS=+
    for v in $5; do
        IFS=$old
        if [ "$1" = add ]; then
            ovs-appctl fdb/add "$2" "$3" "$v" "$4" >/dev/null 2>&1
        else
            ovs-appctl fdb/del "$2" "$v" "$4" >/dev/null 2>&1
        fi
        IFS=+
    done
    IFS=$old
}
quit() {
    [ "$pairs" = 0 ] || nft flush set $family $table up 2>/dev/null
    for x in $closed; do
        ip link set "$x" up 2>/dev/null
    done
    rm -f "$d/closed"
    for p in $items; do
        case "$p" in
            fdb,*)
                r=${p#fdb,}
                br=${r%%,*}
                r=${r#*,}
                r=${r#*,}
                r=${r#*,}
                fdb del "$br" - "${r%%,*}" "${r#*,}"
                ;;
        esac
    done
    exit 0
}
items="$*"
trap quit TERM INT HUP
last=-
written=0
lacp_ok=" "
while :; do
    # Portarna i Open vSwitch med LACP uppe, en gång per varv. Utan partner
    # står det kvar "distributing", med "expired" eller "defaulted".
    case "$items" in
        *ovs=*)
            lacp_ok=" $(ovs-appctl lacp/show 2>/dev/null | awk "/^---- /{p=\$2} /actor state:.*distributing/ && !/expired|defaulted/{printf \"%s \", p}")"
            ;;
    esac
    els=""
    for p in "$@"; do
        case "$p" in
            standby:*|fdb,*) continue ;;
        esac
        peer=${p%%,*}
        rest=${p#*,}
        member=${rest%%,*}
        rest=${rest#*,}
        if carries "${rest%%,*}" "${rest#*,}"; then
            if [ "$family" = netdev ]; then
                e="\"$member\" timeout 10s"
            else
                e="\"$peer\" . \"$member\" timeout 10s"
            fi
            case "$els" in
                *"$e"*) ;;
                *) els="$els${els:+, }$e" ;;
            esac
        fi
    done
    read -r now rest < /proc/uptime
    now=${now%.*}
    # Skrivs när något ändrats, och annars varannan sekund för att förnya
    # livstiden (efter klockan, så att ett långsamt varv inte räcker till).
    if [ "$pairs" = 1 ] && { [ "$els" != "$last" ] || [ $((now - written)) -ge 2 ]; }; then
        cmd="flush set $family $table up"
        [ -z "$els" ] || cmd="$cmd; add element $family $table up { $els }"
        if nft "$cmd"; then
            last=$els
            written=$now
        else
            last=-
        fi
    fi
    # Enhetens adress: fast på den egna porten så länge den bär trafik, så att
    # den inte lärs in på porten mot den andra switchen.
    i=0
    for p in "$@"; do
        case "$p" in
            fdb,*) ;;
            *) continue ;;
        esac
        i=$((i + 1))
        r=${p#fdb,}
        br=${r%%,*}
        r=${r#*,}
        own=${r%%,*}
        r=${r#*,}
        dev=${r%%,*}
        r=${r#*,}
        mac=${r%%,*}
        vlans=${r#*,}
        state=0
        carries "$own" "$br" && state=1
        eval "was=\${was$i:-x}; age=\${age$i:-0}"
        age=$((age + 1))
        if [ "$state" != "$was" ] || [ "$age" -ge 10 ]; then
            if [ "$state" = 1 ]; then
                fdb add "$br" "$dev" "$mac" "$vlans"
            elif [ "$was" != 0 ]; then
                fdb del "$br" "$dev" "$mac" "$vlans"
            fi
            age=0
        fi
        eval "was$i=$state; age$i=$age"
    done
    i=0
    for p in "$@"; do
        case "$p" in
            standby:*) ;;
            *) continue ;;
        esac
        i=$((i + 1))
        r=${p#standby:}
        peers=${r%%:*}
        r=${r#*:}
        mine=${r%%:*}
        r=${r#*:}
        other=${r#*:}
        br=${r%%:*}
        peer=0
        any_carrier "$peers" && peer=1
        shut=0
        case "$closed" in
            *" ${mine%%+*} "*) shut=1 ;;
        esac
        want=0
        if [ "$peer" = 0 ] && serves "$br" "$other"; then
            want=1
        fi
        eval "count=\${count$i:-0}"
        if [ "$want" != "$shut" ]; then
            count=$((count + 1))
        else
            count=0
        fi
        if [ "$shut" = 0 ] && [ "$count" -ge 5 ]; then
            set_ports down "$mine"
            count=0
        # Med kabeln tillbaka ska filtret ligga på plats innan portarna öppnas.
        elif [ "$shut" = 1 ] && [ "$count" -ge 3 ] && { [ "$peer" = 0 ] || [ "$pairs" = 0 ] || [ "$last" != - ]; }; then
            set_ports up "$mine"
            count=0
        fi
        eval "count$i=$count"
    done
    sleep 0.2
done
' sh "$@" </dev/null >/dev/null 2>&1 &
i=0
while [ ! -s "$d/watch.pid" ] && [ "$i" -lt 100 ]; do
    i=$((i + 1))
    sleep 0.02
done
[ -s "$d/watch.pid" ]
"#
}

/// Stoppar vaktslingan, öppnar det den stängt och tar bort dess filer.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar MLAG-vakten.
d="$1"
pid=$(cat "$d/watch.pid" 2>/dev/null)
case "$pid" in
    ""|*[!0-9]*) ;;
    *)
        kill -TERM -"$pid" 2>/dev/null
        i=0
        while kill -0 -"$pid" 2>/dev/null && [ "$i" -lt 100 ]; do
            i=$((i + 1))
            sleep 0.02
        done
        ;;
esac
for x in $(cat "$d/closed" 2>/dev/null); do
    ip link set "$x" up 2>/dev/null
done
rm -f "$d/watch.pid" "$d/closed"
rmdir "$d" "$(dirname "$d")" 2>/dev/null
exit 0
"#
}

/// Är `arg` ett av vakten paren (`peer,member,bond,brygga`)?
pub fn pair_ok(arg: &str) -> bool {
    let f: Vec<&str> = arg.split(',').collect();
    let iface = crate::dot1x::iface_ok;
    f.len() == 4 && iface(f[0]) && iface(f[1]) && (iface(f[2]) || ovs_ok(f[2])) && iface(f[3])
}

/// Är `arg` en port i Open vSwitch (`ovs=PORT/DEV+DEV`)?
fn ovs_ok(arg: &str) -> bool {
    arg.strip_prefix("ovs=")
        .and_then(|r| r.split_once('/'))
        .is_some_and(|(port, devs)| {
            crate::dot1x::iface_ok(port) && devs.split('+').all(crate::dot1x::iface_ok)
        })
}

/// Är `arg` en fast post (`fdb,brygga,ovs=...,DEV,MAC,vlan+vlan`)?
pub fn fdb_ok(arg: &str) -> bool {
    let f: Vec<&str> = arg.split(',').collect();
    f.len() == 6
        && f[0] == "fdb"
        && crate::dot1x::iface_ok(f[1])
        && ovs_ok(f[2])
        && crate::dot1x::iface_ok(f[3])
        && f[4].len() == 17
        && f[4].chars().all(|c| c == ':' || c.is_ascii_hexdigit())
        && f[5].split('+').all(|v| v.parse::<u16>().is_ok_and(|v| v < 4095))
}

pub fn watch_argv(w: &Watcher) -> Vec<String> {
    let mut a = vec![
        "sh".to_string(),
        "-c".into(),
        watch_script().into(),
        WATCH_NAME.into(),
        switch_dir(w.id),
        if w.ovs {
            format!("netdev/{}", table_name(w.id))
        } else {
            table_name(w.id)
        },
    ];
    a.extend(
        w.pairs
            .iter()
            .map(|p| format!("{},{},{},{}", p.peer, p.member, p.other_bond, p.other_bridge)),
    );
    a.extend(w.standby.iter().map(|s| {
        let other = match &s.other {
            Serves::Bond(b) if b.starts_with("ovs=") => b.clone(),
            Serves::Bond(b) => format!("bond={b}"),
            Serves::Ports(p) => format!("ports={}", p.join("+")),
        };
        format!(
            "standby:{}:{}:{}:{other}",
            s.peers.join("+"),
            s.mine.join("+"),
            s.other_bridge
        )
    }));
    a.extend(w.fdb.iter().map(|f| {
        let vlans: Vec<String> = f.vlans.iter().map(u16::to_string).collect();
        format!(
            "fdb,{},{},{},{},{}",
            f.bridge,
            f.own,
            f.dev,
            f.mac,
            vlans.join("+")
        )
    }));
    a
}

/// Är `arg` en grupp att stänga, så som [`watch_argv`] skriver den?
pub fn standby_ok(arg: &str) -> bool {
    let names = |l: &str| !l.is_empty() && l.split('+').all(crate::dot1x::iface_ok);
    let Some([peers, mine, bridge, other]) = arg
        .strip_prefix("standby:")
        .and_then(|r| <[&str; 4]>::try_from(r.split(':').collect::<Vec<_>>()).ok())
    else {
        return false;
    };
    names(peers)
        && names(mine)
        && crate::dot1x::iface_ok(bridge)
        && (other.strip_prefix("bond=").is_some_and(crate::dot1x::iface_ok)
            || ovs_ok(other)
            || other.strip_prefix("ports=").is_some_and(names))
}

pub fn stop_argv(id: NodeId) -> Vec<String> {
    ["sh", "-c", stop_script(), STOP_NAME, &switch_dir(id)]
        .map(String::from)
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server mot två switchar med en kabel emellan.
    fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let h = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let s1 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let s2 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.add_link(h, s1);
        t.add_link(h, s2);
        t.add_link(s1, s2);
        bond::set_dual(&mut t, h, s1, s2, Some(BondMode::Lacp)).unwrap();
        (t, s1, s2)
    }

    #[test]
    fn filtret_och_identiteten() {
        let (t, s1, s2) = lab();
        let g = guards(&t);
        assert_eq!(g.iter().map(|x| x.0).collect::<Vec<_>>(), [s1, s2]);
        let (p1, p2) = (&g[0].1[0], &g[1].1[0]);
        assert_eq!(p1.member, p2.other_bond);
        assert_eq!(p2.member, p1.other_bond);
        assert_eq!(learning_ports(&t).len(), 2);
        let group = &bond::groups(&t)[0];
        assert!(system_mac(group).starts_with("02:4e:4c:"));
        assert_eq!(system_mac(group).len(), 17);

        let pairs = vec![(p1.peer.clone(), p1.member.clone())];
        let s = script(s1, &pairs);
        assert_eq!(parse_script(&s), Some(pairs));
        assert!(parse_script(&format!("{s}flush ruleset\n")).is_none());
        assert!(parse_script(&s.replace("@up counter drop", "counter drop")).is_none());

        // Switchen med högst id stänger sina portar när kabeln mellan dem är av.
        let w = watchers(&t);
        assert_eq!(w.iter().map(|x| x.id).collect::<Vec<_>>(), [s1, s2]);
        assert!(w[0].standby.is_empty());
        let s = &w[1].standby[0];
        assert_eq!((s.peers.len(), s.mine.len()), (1, 1));
        assert_eq!(s.other, Serves::Bond(p2.other_bond.clone()));
        let argv = watch_argv(&w[1]);
        assert!(standby_ok(argv.last().unwrap()), "{argv:?}");
        for bad in [
            "standby:a:b:br",
            "standby:a:b:br:x",
            "standby:a::br:bond=b",
            "standby:a:b;c:br:bond=b",
        ] {
            assert!(!standby_ok(bad), "{bad}");
        }

        // Aktiv/reserv behöver inget filter, men samma stängning.
        let mut backup = t.clone();
        let h = group.a;
        bond::set_dual(&mut backup, h, s1, s2, Some(BondMode::ActiveBackup)).unwrap();
        assert!(guards(&backup).is_empty());
        let w = watchers(&backup);
        assert_eq!(w.iter().map(|x| x.id).collect::<Vec<_>>(), [s2]);
        assert!(matches!(w[0].standby[0].other, Serves::Ports(_)));
        // Open vSwitch och en Linuxbrygga: netdev-filter på den ena, fast
        // adress och ett argument för fdb, och inlärningen av bara på Linux.
        let mut mixed = t.clone();
        mixed.node_mut(s2).unwrap().kind = NodeKind::OvsSwitch;
        let w = watchers(&mixed);
        assert!(!w[0].ovs && w[1].ovs);
        assert_eq!(
            learning_ports(&mixed).iter().map(|p| p.0).collect::<Vec<_>>(),
            [s1]
        );
        let g = &bond::groups(&mixed)[0];
        let mac = host_mac(&mixed, g).unwrap();
        assert_eq!((mac.len(), w[1].fdb[0].mac.clone()), (17, mac));
        let argv = watch_argv(&w[1]);
        assert!(argv[5].starts_with("netdev/"), "{argv:?}");
        assert!(fdb_ok(argv.last().unwrap()), "{argv:?}");
        assert!(pair_ok(&watch_argv(&w[0])[6]));
        let guard = guard_script(s2, true, &w[1].pairs);
        assert_eq!(parse_ovs_script(&guard).unwrap().len(), 2);
        assert!(parse_ovs_script(&format!("{guard}flush ruleset\n")).is_none());
        for bad in [
            "fdb,br,ovs=p/a,d,02:4e:48:00:00:01,0;x",
            "fdb,br,p,d,02:4e:48:00:00:01,0",
        ] {
            assert!(!fdb_ok(bad), "{bad}");
        }

        assert!(dir_ok(&switch_dir(3)) && !dir_ok("/run/natlabb/mlag/s1/.."));
    }
}
