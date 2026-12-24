//! Aktiv/reserv med fler än två kablar: båda ändar ska skicka på samma kabel.
//!
//! En Linux-ände tar emot på alla bondets kablar (`all_slaves_active`), så där
//! spelar det ingen roll vilken den andra änden valt. Open vSwitch kastar
//! däremot allt som kommer på en reservkabel, och väljer en reserv på måfå när
//! den aktiva går ner. Därför följer en fast vaktslinga varje sådant bond (minst
//! tre kablar och en Open vSwitch i någon ände) och pekar ut samma kabel i båda
//! ändar: den första, i ritningens ordning, som har länk. Valet skrivs som
//! `primary` i båda ändar (`other_config:bond-primary` i Open vSwitch), och
//! bara när det ändras.
//!
//! Dör vakten ligger den senast valda kabeln kvar som `primary`, så det blir
//! aldrig sämre än utan vakt: först nästa gång den valda går ner kan ändarna
//! välja olika, tills nätet byggs om.

use crate::bond::{self, BondMode, Group};
use crate::model::{NodeKind, Topology};

/// Mappen (som root) för vakternas pid-filer.
pub const RUN_DIR: &str = "/run/natlabb/bond";
/// `$0` i skripten, så att `allow` känner igen dem.
pub const WATCH_NAME: &str = "natlabb-bond-watch";
pub const STOP_NAME: &str = "natlabb-bond-stop";

/// En ände av bondet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// Bond-porten i en Open vSwitch.
    Ovs(String),
    /// Kärnans bond, i en namnrymd eller datorns egen.
    Link(Option<String>, String),
}

impl End {
    fn arg(&self) -> String {
        match self {
            End::Ovs(name) => format!("ovs,{name}"),
            End::Link(ns, name) => format!("link,{},{name}", ns.as_deref().unwrap_or("-")),
        }
    }
}

/// Ett bond som behöver vakten.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watch {
    /// Gruppens första kabel.
    pub id: u32,
    pub ends: [End; 2],
    /// Kablarna i ordning: (gränssnittet i första änden, i andra änden).
    pub cables: Vec<(String, String)>,
}

fn watch(t: &Topology, g: &Group) -> Option<Watch> {
    let ovs = [g.a, g.b]
        .iter()
        .any(|n| t.node(*n).is_some_and(|n| n.kind == NodeKind::OvsSwitch));
    if g.second.is_some() || g.mode != BondMode::ActiveBackup || g.links.len() < 3 || !ovs {
        return None;
    }
    let end = |node| {
        let n = t.node(node)?;
        let name = bond::iface_name(t, node, g.primary());
        Some(if n.kind == NodeKind::OvsSwitch {
            End::Ovs(name)
        } else {
            End::Link(n.netns().map(String::from), name)
        })
    };
    let cables = bond::members(t, g, g.a)
        .into_iter()
        .zip(bond::members(t, g, g.b))
        .map(|(a, b)| (a.0, b.0))
        .collect();
    Some(Watch {
        id: g.primary(),
        ends: [end(g.a)?, end(g.b)?],
        cables,
    })
}

/// Bonden som behöver vakten.
pub fn watches(t: &Topology) -> Vec<Watch> {
    bond::groups(t).iter().filter_map(|g| watch(t, g)).collect()
}

pub fn bond_dir(id: u32) -> String {
    format!("{RUN_DIR}/b{id}")
}

/// Är `d` en katalog som [`bond_dir`] ger?
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix("/b"))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Startar vaktslingan och väntar på pid-filen. `$1` är katalogen, `$2` och
/// `$3` ändarna (`ovs,port` eller `link,namnrymd,bond`, `-` för datorns egen
/// namnrymd) och resten kablarna (`gränssnitt,gränssnitt`, i ändarnas
/// ordning).
pub fn watch_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: pekar ut samma kabel i båda ändar av ett bond i aktiv/reserv.
d="$1"
mkdir -p "$d"
old=$(cat "$d/watch.pid" 2>/dev/null)
case "$old" in
    ""|*[!0-9]*) ;;
    *) kill -TERM -"$old" 2>/dev/null; sleep 0.1 ;;
esac
rm -f "$d/watch.pid"
setsid sh -c '
d="$1"
one="$2"
two="$3"
shift 3
echo $$ > "$d/watch.pid"
trap "exit 0" TERM INT HUP
# Peka ut gränssnittet $2 i änden $1.
prefer() {
    rest=${1#*,}
    case "$1" in
        ovs,*) ovs-vsctl --if-exists --timeout=5 set port "$rest" "other_config:bond-primary=$2" ;;
        link,-,*) ip link set "${rest#*,}" type bond primary "$2" ;;
        *) ip -n "${rest%%,*}" link set "${rest#*,}" type bond primary "$2" ;;
    esac
}
# Länken läses på Open vSwitchens gränssnitt, som sitter i datorns namnrymd.
case "$one" in
    ovs,*) side=1 ;;
    *) side=2 ;;
esac
last=-
while :; do
    for c in "$@"; do
        a=${c%%,*}
        b=${c#*,}
        probe=$a
        [ "$side" = 1 ] || probe=$b
        up=0
        read -r up 2>/dev/null < "/sys/class/net/$probe/carrier" || continue
        [ "$up" = 1 ] || continue
        if [ "$c" != "$last" ]; then
            if prefer "$one" "$a" && prefer "$two" "$b"; then
                last=$c
            fi
        fi
        break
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

/// Stoppar vaktslingan och tar bort dess filer.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar vakten för ett bond.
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

pub fn watch_argv(w: &Watch) -> Vec<String> {
    let mut a: Vec<String> = ["sh", "-c", watch_script(), WATCH_NAME]
        .map(String::from)
        .to_vec();
    a.push(bond_dir(w.id));
    a.extend(w.ends.iter().map(End::arg));
    a.extend(w.cables.iter().map(|(a, b)| format!("{a},{b}")));
    a
}

pub fn stop_argv(id: u32) -> Vec<String> {
    ["sh", "-c", stop_script(), STOP_NAME, &bond_dir(id)]
        .map(String::from)
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab(kind: NodeKind, cables: usize, mode: BondMode) -> Topology {
        let mut t = Topology::default();
        let s = t.add_node(kind, [0.0, 0.0]);
        let p = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        for _ in 0..cables {
            t.add_link(s, p);
        }
        bond::set(&mut t, s, p, Some(mode)).unwrap();
        t
    }

    #[test]
    fn bara_tre_kablar_i_aktiv_reserv_med_open_vswitch() {
        let t = lab(NodeKind::OvsSwitch, 3, BondMode::ActiveBackup);
        let w = &watches(&t)[0];
        assert_eq!(w.cables.len(), 3);
        assert!(matches!(w.ends[0], End::Ovs(_)) && matches!(w.ends[1], End::Link(Some(_), _)));
        let a = watch_argv(w);
        assert!(
            a[5].starts_with("ovs,nlbond") && a[6].starts_with("link,pc"),
            "{a:?}"
        );
        assert!(dir_ok(&a[4]) && !dir_ok("/run/natlabb/bond/b1/.."));
        for t in [
            lab(NodeKind::OvsSwitch, 2, BondMode::ActiveBackup),
            lab(NodeKind::OvsSwitch, 3, BondMode::Lacp),
            lab(NodeKind::Switch, 3, BondMode::ActiveBackup),
        ] {
            assert!(watches(&t).is_empty());
        }
    }
}
