//! LACP mot två switchar (MLAG): det som gör att två Linuxbryggor uppträder
//! som en switch för enheten med bondet (grupperna finns i [`crate::bond`]).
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
use crate::model::{LinkId, NodeId, NodeKind, Topology};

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
    /// Porten (bondet) mot enheten.
    pub member: String,
    /// Den andra switchens bond mot enheten, och dess brygga.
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

/// Vaktslingan för en switch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watcher {
    pub id: NodeId,
    pub pairs: Vec<Pair>,
    pub standby: Vec<Standby>,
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

/// Switcharna som behöver filtret, med sina par.
pub fn guards(t: &Topology) -> Vec<(NodeId, Vec<Pair>)> {
    let mut out: std::collections::BTreeMap<NodeId, Vec<Pair>> = Default::default();
    for g in lacp_groups(t) {
        let Some(second) = g.second else { continue };
        for (me, other) in [(g.b, second), (second, g.b)] {
            let (Some(n), Some(o)) = (t.node(me), t.node(other)) else {
                continue;
            };
            if n.kind != NodeKind::Switch || o.kind != NodeKind::Switch {
                continue;
            }
            let name = |s: NodeId| {
                bond::links_to(t, &g, s)
                    .first()
                    .map(|l| bond::iface_name(t, s, *l))
            };
            let (Some(member), Some(other_bond)) = (name(me), name(other)) else {
                continue;
            };
            for peer in peer_ports(t, me, other) {
                out.entry(me).or_default().push(Pair {
                    peer,
                    member: member.clone(),
                    other_bond: other_bond.clone(),
                    other_bridge: o.name.clone(),
                });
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
        let peers = devices(
            t,
            high,
            t.links
                .iter()
                .filter(|k| k.ends_for(high).is_some() && k.other(high) == low)
                .map(|k| k.id),
        );
        let mine = devices(t, high, bond::links_to(t, &g, high).into_iter());
        let other = match g.mode {
            BondMode::Lacp => match bond::links_to(t, &g, low).first() {
                Some(first) => Serves::Bond(bond::iface_name(t, low, *first)),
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
        pairs: Vec::new(),
        standby: Vec::new(),
    };
    for (id, pairs) in guards(t) {
        out.entry(id).or_insert_with(|| empty(id)).pairs = pairs;
    }
    for (id, s) in standbys(t) {
        out.entry(id).or_insert_with(|| empty(id)).standby.push(s);
    }
    out.into_values().collect()
}

/// Portarna som inte ska lära sig adresser: (switch, port).
pub fn learning_ports(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out: Vec<(NodeId, String)> = guards(t)
        .into_iter()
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
/// katalogen, `$2` tabellen och resten par (`peer,member,bond,brygga`) och
/// grupper att stänga (`standby:peers:egna:brygga:bond=NAMN` eller `ports=...`,
/// listor med `+`).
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
        standby:*) ;;
        *) pairs=1 ;;
    esac
done
quit() {
    [ "$pairs" = 0 ] || nft flush set bridge $table up 2>/dev/null
    for x in $closed; do
        ip link set "$x" up 2>/dev/null
    done
    rm -f "$d/closed"
    exit 0
}
trap quit TERM INT HUP
last=-
n=0
while :; do
    els=""
    for p in "$@"; do
        case "$p" in
            standby:*) continue ;;
        esac
        peer=${p%%,*}
        rest=${p#*,}
        member=${rest%%,*}
        rest=${rest#*,}
        if carries "${rest%%,*}" "${rest#*,}"; then
            els="$els${els:+, }\"$peer\" . \"$member\" timeout 10s"
        fi
    done
    n=$((n + 1))
    # Skrivs när något ändrats, och annars då och då för att förnya livstiden.
    if [ "$pairs" = 1 ] && { [ "$els" != "$last" ] || [ "$n" -ge 10 ]; }; then
        cmd="flush set bridge $table up"
        [ -z "$els" ] || cmd="$cmd; add element bridge $table up { $els }"
        if nft "$cmd"; then
            last=$els
            n=0
        else
            last=-
        fi
    fi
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

pub fn watch_argv(w: &Watcher) -> Vec<String> {
    let mut a = vec![
        "sh".to_string(),
        "-c".into(),
        watch_script().into(),
        WATCH_NAME.into(),
        switch_dir(w.id),
        table_name(w.id),
    ];
    a.extend(
        w.pairs
            .iter()
            .map(|p| format!("{},{},{},{}", p.peer, p.member, p.other_bond, p.other_bridge)),
    );
    a.extend(w.standby.iter().map(|s| {
        let other = match &s.other {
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
        assert!(dir_ok(&switch_dir(3)) && !dir_ok("/run/natlabb/mlag/s1/.."));
    }
}
