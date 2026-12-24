//! Feltestets tillägg till [`super`]: tjänsteproben (TCP-anslutningar eller DNS-frågor),
//! kraschen av keepalived och avläsningen av vad spanning tree gjorde.

use std::collections::BTreeMap;
use std::time::Duration;

use super::{Exec, Probe, argv, in_ns};
use crate::model::{Node, NodeKind, Service, ServiceKind, Topology};
use crate::stp::{self, Bridge};
use crate::{rstpd, services, vrrp};

/// `$0` i skripten.
pub const PROBE_NAME: &str = "natlabb-faulttest-tjanst";
pub const CRASH_NAME: &str = "natlabb-faulttest-krasch";
pub const CLEAN_NAME: &str = "natlabb-faulttest-vrrp-stada";
/// Sekunder mellan tjänsteförsöken.
pub const INTERVAL: f64 = 0.1;

/// En ny TCP-anslutning, eller en DNS-fråga (rotens NS) över UDP, i taget med en tiondels sekunds
/// paus, i `$4` sekunder. `$4` = 0 gör ett enda försök. En rad per försök: nummer, start, slut,
/// kod. Bara inbyggda kommandon och underskal: nya program per försök hinner inte med på en
/// långsam dator.
pub fn probe_script() -> &'static str {
    r#"#!/bin/bash
# Nätlabb: feltestets tjänsteprob.
export LC_ALL=C
kind="$1"
addr="$2"
port="$3"
secs="$4"
# En paus utan att starta `sleep`: läsning med tidsgräns från ett tomt rör.
exec {z}<> <(:)
nap() { read -r -t "$1" -u "$z"; }
connect() {
    if [ "$kind" = tcp ]; then
        exec 3<>"/dev/tcp/$addr/$port"
    else
        exec 3<>"/dev/udp/$addr/$port" || return 1
        printf 'NL\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01' >&3
        x=
        read -r -N 1 -u 3 x
        [ -n "$x" ]
    fi
}
one() {
    ( connect ) 2>/dev/null &
    p=$!
    limit=$((${EPOCHREALTIME/./} + 900000))
    while kill -0 "$p" 2>/dev/null; do
        if [ "${EPOCHREALTIME/./}" -ge "$limit" ]; then
            kill -9 "$p" 2>/dev/null
            break
        fi
        nap 0.01
    done
    wait "$p" 2>/dev/null
}
if [ "$secs" = 0 ]; then
    one
    exit
fi
end=$((SECONDS + secs))
i=0
while [ "$SECONDS" -lt "$end" ]; do
    i=$((i + 1))
    s=$EPOCHREALTIME
    one
    rc=$?
    echo "$i $s $EPOCHREALTIME $rc"
    nap 0.1
done
"#
}

/// Dödar keepalived som vid en krasch: ingen annons om att den lämnar, och adresserna blir kvar.
pub fn crash_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: kraschar nodens keepalived.
d="$1"
[ -f "$d/keepalived.pid" ] || exit 1
# Föräldern stoppas först, så att den inte startar en ny VRRP-process.
pkill -STOP -F "$d/keepalived.pid" keepalived || exit 1
pkill -9 -F "$d/vrrp.pid" keepalived
pkill -9 -F "$d/keepalived.pid" keepalived
"#
}

/// Tar bort det en kraschad keepalived lämnat: `$1` katalogen, därefter par av adress och
/// gränssnitt.
pub fn clean_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: städar efter en kraschad keepalived.
d="$1"
shift
while [ "$#" -ge 2 ]; do
    ip addr del "$1" dev "$2" 2>/dev/null
    shift 2
done
rm -f "$d/keepalived.pid" "$d/vrrp.pid"
exit 0
"#
}

pub fn crash_argv(node: &str) -> Vec<String> {
    in_ns(
        node,
        argv(&["sh", "-c", crash_script(), CRASH_NAME, &vrrp::node_dir(node)]),
    )
}

/// Städningen efter kraschen på `n`: de virtuella adresserna som inte också är nodens egna.
pub fn clean_argv(t: &Topology, n: &Node) -> Vec<String> {
    let own: Vec<&String> = t
        .links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .flat_map(|(me, _)| &me.iface.addrs)
        .collect();
    let mut a = argv(&["sh", "-c", clean_script(), CLEAN_NAME, &vrrp::node_dir(&n.name)]);
    for i in n.ns.vrrp.iter() {
        for (ip, len) in vrrp::addresses(i) {
            let cidr = format!("{ip}/{len}");
            if !own.contains(&&cidr) {
                a.extend([cidr, i.iface.trim().to_string()]);
            }
        }
    }
    in_ns(&n.name, a)
}

/// Hur tjänsten kan provas: (`tcp` eller `udp`, port). `None`: bara ping säger något.
pub fn method(s: &Service) -> Option<(&'static str, u16)> {
    use ServiceKind as K;
    match s.kind {
        K::Dns => Some(("udp", services::port(s))),
        K::Web | K::Balancer | K::Database | K::Proxy | K::Mail | K::Ldap | K::Fileserver => {
            Some(("tcp", services::port(s)))
        }
        _ => None,
    }
}

/// Tjänstens namn i resultatet, t.ex. `Nginx, TCP 80`.
pub fn row_name(s: &Service) -> String {
    let (kind, port) = method(s).unwrap_or(("", 0));
    let what = if s.kind == ServiceKind::Dns {
        "DNS-fråga"
    } else {
        kind
    };
    format!("{}, {} {port}", s.engine.label(), what.replace("tcp", "TCP"))
}

pub fn probe_argv(ns: &str, kind: &str, address: &str, port: u16, secs: u64) -> Vec<String> {
    in_ns(
        ns,
        argv(&[
            "bash",
            "-c",
            probe_script(),
            PROBE_NAME,
            kind,
            address,
            &port.to_string(),
            &secs.to_string(),
        ]),
    )
}

/// Tjänsteprobens rader som samma slags mätning som ping.
pub fn parse(text: &str) -> Probe {
    let mut p = Probe::default();
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        let [seq, start, end, rc] = w.as_slice() else {
            continue;
        };
        let (Ok(seq), Ok(start), Ok(end)) = (seq.parse::<u64>(), start.parse::<f64>(), end.parse::<f64>())
        else {
            continue;
        };
        p.max_seq = p.max_seq.max(seq);
        p.last = p.last.max(end);
        if *rc == "0" {
            p.replies.insert(seq, (end, end - start));
        }
    }
    p
}

/// Spanning tree-lägena i de switchar som kör det.
pub(super) fn tree_states(t: &Topology, exec: &Exec) -> BTreeMap<String, Bridge> {
    let read = |a: Vec<String>| {
        let o = exec(&a, Duration::from_secs(20));
        o.ok().then_some(o.stdout)
    };
    let mut out = BTreeMap::new();
    let mut kernel = false;
    for n in t.nodes.iter().filter(|n| n.kind.is_switch() && n.switch.stp) {
        if n.kind == NodeKind::OvsSwitch {
            if let Some(o) = read(stp::ovs_show_argv(n.switch.rstp, &n.name)) {
                out.insert(n.name.clone(), stp::parse_ovs(&o));
            }
        } else if rstpd::applies(n) {
            if let Some(b) = read(rstpd::show_argv(n.id)).and_then(|o| rstpd::parse_state(&o)) {
                out.insert(n.name.clone(), b);
            }
        } else {
            kernel = true;
        }
    }
    if kernel && let Some(o) = read(argv(&["ip", "-d", "-j", "link", "show"])) {
        out.extend(stp::parse_links(&o));
    }
    out
}

/// Portarna som var spärrade före felet och vidarebefordrade medan det var kvar.
pub fn took_over(before: &BTreeMap<String, Bridge>, during: &BTreeMap<String, Bridge>) -> Vec<String> {
    let mut out = Vec::new();
    for (name, b) in before {
        let Some(now) = during.get(name) else { continue };
        for p in b.ports.iter().filter(|p| stp::is_blocked(&p.state)) {
            if now
                .ports
                .iter()
                .any(|q| q.name == p.name && q.state == "forwarding")
            {
                out.push(format!("porten {} på {name}", p.name));
            }
        }
    }
    out
}
