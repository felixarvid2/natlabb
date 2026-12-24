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
//! Går kabeln mellan switcharna sönder når de inte längre varandras datorer;
//! någon "split brain"-hantering finns inte.
//!
//! I aktiv/reserv behövs inget av detta: enheten kastar allt som kommer på
//! reservkabeln.

use crate::bond::{self, BondMode, Group};
use crate::model::{NodeId, NodeKind, Topology};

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
    format!("{:?}", guards(t))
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
/// katalogen, `$2` tabellen och resten par (`peer,member,bond,brygga`).
pub fn watch_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: spärrar mot dubbla ramar i en MLAG-switch så länge den andra switchen når enheten.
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
# Bär switchens bond $1 i bryggan $2 trafik? 32 är LACP-läget distributing.
carries() {
    f=0
    read -r f 2>/dev/null < "/sys/class/net/$2/flags" || return 1
    [ $((f & 1)) = 1 ] && carrier "$1" || return 1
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
trap "nft flush set bridge $table up 2>/dev/null; exit 0" TERM INT HUP
last=-
n=0
while :; do
    els=""
    for p in "$@"; do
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
    if [ "$els" != "$last" ] || [ "$n" -ge 10 ]; then
        cmd="flush set bridge $table up"
        [ -z "$els" ] || cmd="$cmd; add element bridge $table up { $els }"
        if nft "$cmd"; then
            last=$els
            n=0
        else
            last=-
        fi
    fi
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

/// Stoppar vaktslingan och tar bort dess filer.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar MLAG-vakten.
d="$1"
pid=$(cat "$d/watch.pid" 2>/dev/null)
case "$pid" in
    ""|*[!0-9]*) ;;
    *) kill -TERM -"$pid" 2>/dev/null ;;
esac
rm -f "$d/watch.pid"
rmdir "$d" "$(dirname "$d")" 2>/dev/null
exit 0
"#
}

pub fn watch_argv(id: NodeId, pairs: &[Pair]) -> Vec<String> {
    let mut a = vec![
        "sh".to_string(),
        "-c".into(),
        watch_script().into(),
        WATCH_NAME.into(),
        switch_dir(id),
        table_name(id),
    ];
    a.extend(
        pairs
            .iter()
            .map(|p| format!("{},{},{},{}", p.peer, p.member, p.other_bond, p.other_bridge)),
    );
    a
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

        // Aktiv/reserv behöver inget filter.
        let mut backup = t.clone();
        let h = group.a;
        bond::set_dual(&mut backup, h, s1, s2, Some(BondMode::ActiveBackup)).unwrap();
        assert!(guards(&backup).is_empty());
        assert!(dir_ok(&switch_dir(3)) && !dir_ok("/run/natlabb/mlag/s1/.."));
    }
}
