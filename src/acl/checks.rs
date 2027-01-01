//! Varningarna om access-listor.

use std::net::Ipv4Addr;

use super::{Acl, Action, Packet, applies, find, name_ok};
use crate::model::{Node, Topology};

/// Problem som `validate` varnar för. Tomt = inget att anmärka.
pub fn problems(t: &Topology, n: &Node) -> Vec<String> {
    let mut out = problems4(t, n);
    out.extend(super::v6::problems(t, n));
    out
}

fn problems4(t: &Topology, n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    let ns = &n.ns;
    if ns.acls.is_empty() && ns.acl_bind.is_empty() && ns.nat_list.is_empty() {
        return out;
    }
    let name = &n.name;
    if !applies(n) {
        out.push(format!(
            "Access-listorna i `{name}` används inte: de byggs bara på routrar."
        ));
        return out;
    }
    let ifaces = crate::frr::interfaces(t, n);
    for (i, a) in ns.acls.iter().enumerate() {
        if !name_ok(&a.name) {
            out.push(format!(
                "Access-listan \"{}\" i `{name}` har ett namn som inte går att använda (bokstäver, siffror, _ - .), så den lämnas bort.",
                a.name
            ));
            continue;
        }
        if ns.acls[..i].iter().any(|b| b.name == a.name) {
            out.push(format!(
                "`{name}` har två access-listor som heter {}; bara den första används.",
                a.name
            ));
        }
        let used = ns.nat_list == a.name
            || ns.acl_bind.iter().any(|b| b.acl == a.name)
            || ns
                .route_maps
                .iter()
                .flat_map(|m| &m.clauses)
                .any(|c| c.match_address.contains(&a.name));
        if !used {
            out.push(format!(
                "Access-listan {} i `{name}` används inte: lägg den på ett gränssnitt (ip access-group).",
                a.name
            ));
        }
        if !a.has_rules() {
            out.push(format!(
                "Access-listan {} i `{name}` har inga regler och släpper därför igenom allt.",
                a.name
            ));
        }
        let rules: Vec<_> = a.entries.iter().filter(|e| e.action != Action::Remark).collect();
        for (j, e) in rules.iter().enumerate() {
            if let Some(by) = rules[..j].iter().find(|b| b.covers(a.extended, e)) {
                out.push(format!(
                    "Access-listan {} i `{name}`: rad {} träffar aldrig, eftersom rad {} redan matchar samma paket.",
                    a.name, e.seq, by.seq
                ));
            }
        }
    }
    for (i, b) in ns.acl_bind.iter().enumerate() {
        if find(n, &b.acl).is_none() {
            out.push(format!(
                "`{name}` {} {}: det finns ingen access-lista som heter {}, så allt släpps igenom.",
                b.iface,
                b.direction(),
                b.acl
            ));
        }
        let tunnel = ["wg", "tun", "ppp", "gre", "lo"]
            .iter()
            .any(|p| b.iface.starts_with(p));
        if !tunnel && !ifaces.iter().any(|x| x.0 == b.iface) {
            out.push(format!(
                "Access-listan {} ligger på `{}`, som inte finns på `{name}`.",
                b.acl, b.iface
            ));
        }
        if ns.acl_bind[..i]
            .iter()
            .any(|x| x.iface == b.iface && x.out == b.out)
        {
            out.push(format!(
                "`{name}` har två access-listor {} på {}; bara den första används.",
                b.direction(),
                b.iface
            ));
        }
    }
    if !ns.nat_list.is_empty() && find(n, &ns.nat_list).is_none() {
        out.push(format!(
            "NAT i `{name}` pekar på access-listan {}, som inte finns, så allt översätts.",
            ns.nat_list
        ));
    }
    for b in ns.acl_bind.iter().filter(|b| !b.out) {
        let Some(a) = find(n, &b.acl) else { continue };
        for what in blocked_protocols(n, a, &b.iface, &ifaces) {
            out.push(format!(
                "Access-listan {} in på {} i `{name}` stoppar {what}. Lägg till en permit-rad för det.",
                b.acl, b.iface
            ));
        }
    }
    out
}

/// Protokoll som routern lyssnar efter på `iface` men som listan nekar.
fn blocked_protocols(n: &Node, a: &Acl, iface: &str, ifaces: &[(String, Vec<String>)]) -> Vec<&'static str> {
    let Some((own, len)) = ifaces.iter().find(|x| x.0 == iface).and_then(|(_, addrs)| {
        addrs.iter().find_map(|a| {
            let (ip, len) = a.trim().split_once('/')?;
            Some((ip.parse::<Ipv4Addr>().ok()?, len.parse::<u32>().ok()?))
        })
    }) else {
        return Vec::new();
    };
    // En granne i samma nät: adressen efter eller före den egna.
    let mask = u32::MAX.checked_shl(32 - len.min(32)).unwrap_or(0);
    let base = u32::from(own) & mask;
    let peer = Ipv4Addr::from(if u32::from(own) > base + 1 {
        base + 1
    } else {
        base + 2
    });
    let multi = |last: u8| Ipv4Addr::new(224, 0, 0, last);
    let denied = |p: Packet| !a.permits(&p);
    let r = &n.ns.routing;
    let mut out = Vec::new();
    if r.ospf
        .as_ref()
        .is_some_and(|o| o.ifaces.iter().any(|i| i.iface == iface && !i.passive))
        && denied(Packet::proto(89, peer, multi(5)))
    {
        out.push("OSPF");
    }
    if r.rip
        .as_ref()
        .is_some_and(|x| x.ifaces.iter().any(|i| i.iface == iface))
        && denied(Packet::ports(17, peer, 520, multi(9), 520))
    {
        out.push("RIP");
    }
    let neighbor = r.bgp.iter().flat_map(|b| &b.neighbors).find_map(|x| {
        let ip: Ipv4Addr = x.address.trim().parse().ok()?;
        (u32::from(ip) & mask == base).then_some(ip)
    });
    if let Some(ip) = neighbor
        && (denied(Packet::ports(6, ip, 40000, own, 179)) || {
            let mut back = Packet::ports(6, ip, 179, own, 40000);
            back.ack_or_rst = true;
            denied(back)
        })
    {
        out.push("BGP");
    }
    if r.pim.is_some() && denied(Packet::proto(103, peer, multi(13))) {
        out.push("PIM");
    }
    if n.ns.vrrp.iter().any(|v| v.iface == iface) && denied(Packet::proto(112, peer, multi(18))) {
        out.push("VRRP");
    }
    // HSRP: UDP 1985 till 224.0.0.2 eller 224.0.0.102.
    if n.ns.hsrp.iter().any(|g| {
        g.iface == iface && {
            let to = if g.v2 { 102 } else { 2 };
            denied(Packet::ports(17, peer, 1985, multi(to), 1985))
        }
    }) {
        out.push("HSRP");
    }
    if n.ns.dhcp_servers.iter().any(|d| d.iface == iface)
        || n.ns
            .dhcp_relay
            .as_ref()
            .is_some_and(|d| d.ifaces.iter().any(|i| i == iface))
    {
        let discover = Packet::ports(17, Ipv4Addr::UNSPECIFIED, 68, Ipv4Addr::BROADCAST, 67);
        if denied(discover) {
            out.push("DHCP");
        }
    }
    out
}
