//! `show running-config`: enhetens inställningar ur ritningen, som kommandon.
//! Hemligheter döljs som överallt ([`crate::assistant::mask`]).

use std::net::Ipv4Addr;

use super::{ifname, routemap};
use crate::assistant::mask;
use crate::l3switch;
use crate::model::NodeKind;
use crate::model::{Iface, MirrorDirection, Node, NodeId, PortSecurityAction, Topology, VlanMode};

fn dotted(len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0))
}

fn v4(a: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = a.split_once('/')?;
    Some((ip.parse().ok()?, len.parse().ok()?))
}

/// `adress mask`, eller nätet för en ruta.
fn network_of(a: Ipv4Addr, len: u8) -> (Ipv4Addr, Ipv4Addr) {
    let mask = dotted(len);
    (Ipv4Addr::from(u32::from(a) & u32::from(mask)), mask)
}

fn name_of(t: &Topology, node: NodeId, iface: &str) -> String {
    ifname::alias(t, node, iface).unwrap_or_else(|| iface.to_string())
}

fn addresses(out: &mut Vec<String>, addrs: &[String]) {
    let mut first = true;
    for a in addrs {
        match v4(a) {
            Some((ip, len)) => {
                let secondary = if first { "" } else { " secondary" };
                out.push(format!(" ip address {ip} {}{secondary}", dotted(len)));
                first = false;
            }
            None => out.push(format!(" ipv6 address {a}")),
        }
    }
}

fn vlan_text(v: &[u16]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut v = v.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        out.push(match j - i {
            0 => v[i].to_string(),
            1 => format!("{},{}", v[i], v[j]),
            _ => format!("{}-{}", v[i], v[j]),
        });
        i = j + 1;
    }
    out.join(",")
}

/// Raderna inne i ett kabelgränssnitt.
fn port_lines(n: &Node, i: &Iface) -> Vec<String> {
    let mut out = Vec::new();
    if !i.description.is_empty() {
        out.push(format!(" description {}", i.description));
    }
    if !i.vrf.is_empty() {
        out.push(format!(" vrf forwarding {}", i.vrf));
    }
    if i.dhcp {
        out.push(" ! adressen hämtas med DHCP".into());
    } else {
        addresses(&mut out, &i.addrs);
    }
    if let Some(m) = i.mtu {
        out.push(format!(" mtu {m}"));
    }
    if n.kind.is_switch() {
        match &i.vlan {
            VlanMode::None => {}
            VlanMode::Access(v) => {
                out.push(" switchport mode access".into());
                out.push(format!(" switchport access vlan {v}"));
            }
            VlanMode::Trunk(v) => {
                out.push(" switchport mode trunk".into());
                out.push(format!(" switchport trunk allowed vlan {}", vlan_text(v)));
                if let Some(native) = i.native_vlan {
                    out.push(format!(" switchport trunk native vlan {native}"));
                }
            }
        }
        if let Some(v) = i.voice_vlan {
            out.push(format!(" switchport voice vlan {v}"));
        }
        if let Some(p) = &i.port_security {
            out.push(" switchport port-security".into());
            out.push(format!(" switchport port-security maximum {}", p.max_macs));
            if p.sticky {
                out.push(" switchport port-security mac-address sticky".into());
            }
            for m in &p.allowed {
                out.push(format!(" switchport port-security mac-address {m}"));
            }
            let action = match p.violation {
                PortSecurityAction::Protect => "protect",
                PortSecurityAction::Restrict => "restrict",
                PortSecurityAction::Shutdown => "shutdown",
            };
            out.push(format!(" switchport port-security violation {action}"));
        }
        if let Some(c) = i.stp_cost {
            out.push(format!(" spanning-tree cost {c}"));
        }
        if let Some(p) = i.stp_priority {
            out.push(format!(" spanning-tree port-priority {p}"));
        }
        if i.dot1x {
            out.push(" dot1x port-control auto".into());
        }
        if let Some(a) = &i.nac {
            if a.mab {
                out.push(" mab".into());
            }
            if let Some(v) = a.guest_vlan {
                out.push(format!(
                    " authentication event no-response action authorize vlan {v}"
                ));
            }
            if let Some(v) = a.fail_vlan {
                out.push(format!(" authentication event fail action authorize vlan {v}"));
            }
        }
        if n.switch
            .snooping
            .as_ref()
            .is_some_and(|s| s.trusted.contains(&i.name))
        {
            out.push(" ip dhcp snooping trust".into());
        }
    }
    if !i.up {
        out.push(" shutdown".into());
    }
    out
}

/// `ip flow ingress` på ett mätt gränssnitt.
fn flow_line(t: &Topology, n: &Node, iface: &str, out: &mut Vec<String>) {
    if let Some(f) = &n.flow_export
        && crate::flode::interfaces(t, n, f).iter().any(|i| i == iface)
    {
        out.push(" ip flow ingress".into());
    }
}

/// `ip flow-export ...`, de globala raderna.
fn flow_export_lines(t: &Topology, n: &Node, out: &mut Vec<String>) {
    let Some(f) = &n.flow_export else { return };
    if let Some(ip) = crate::flode::collector_address(t, n.id, f) {
        out.push(format!(
            "ip flow-export destination {ip} {}",
            crate::flode::NETFLOW_PORT
        ));
    }
    let version = match f.version {
        crate::model::FlowVersion::V9 => "9",
        crate::model::FlowVersion::Ipfix => "10",
    };
    out.push(format!("ip flow-export version {version}"));
}

fn interfaces(t: &Topology, n: &Node, out: &mut Vec<String>) {
    let groups = ifname::bonds(t, n.id);
    for port in ifname::ports(t, n.id) {
        let Some(link) = t.link(port.link) else { continue };
        let Some((mine, peer)) = link.ends_for(n.id) else {
            continue;
        };
        let group = groups.iter().find(|g| g.2.contains(&port.link));
        // Ett bonds inställningar finns på dess första kabel.
        let primary = group
            .and_then(|g| g.2.first())
            .and_then(|l| t.link(*l))
            .and_then(|l| l.ends_for(n.id))
            .map_or(&mine.iface, |(m, _)| &m.iface);
        let mut settings = primary.clone();
        settings.up = mine.iface.up;
        let peer = t.node(peer.node).map_or("?", |p| p.name.as_str());
        // Cisco har inget aktiv/reserv-läge, så det står bara i kommentaren.
        let backup = if link.bond == Some(crate::bond::BondMode::ActiveBackup) {
            ", aktiv/reserv"
        } else {
            ""
        };
        out.push(format!(
            "! {} = {}, kabel till {peer}{backup}",
            port.alias(),
            port.name
        ));
        out.push(format!("interface {}", port.alias()));
        out.extend(port_lines(n, &settings));
        macsec_lines(link, n.id, out);
        if let Some(g) = group {
            out.push(format!(" channel-group {} mode active", g.0));
        }
        if let Some(relay) = &n.ns.dhcp_relay
            && relay.ifaces.contains(&port.name)
        {
            out.push(format!(" ip helper-address {}", relay.server));
        }
        policy_line(n, &port.name, out);
        flow_line(t, n, &port.name, out);
        ospf_lines(n, &port.name, out);
        eigrp_lines(n, &port.name, out);
        standby_lines(n, &port.name, out, |i| name_of(t, n.id, i));
        super::acl::group_lines(n, &port.name, out);
        out.push("!".into());
        for sub in &primary.vlans {
            let name = format!("{}.{}", port.name, sub.vid);
            out.push(format!("interface {}.{}", port.alias(), sub.vid));
            out.push(format!(" encapsulation dot1q {}", sub.vid));
            if !sub.vrf.is_empty() {
                out.push(format!(" vrf forwarding {}", sub.vrf));
            }
            addresses(out, &sub.addrs);
            if let Some(relay) = &n.ns.dhcp_relay
                && relay.ifaces.contains(&name)
            {
                out.push(format!(" ip helper-address {}", relay.server));
            }
            policy_line(n, &name, out);
            ospf_lines(n, &name, out);
            eigrp_lines(n, &name, out);
            standby_lines(n, &name, out, |i| name_of(t, n.id, i));
            super::acl::group_lines(n, &name, out);
            out.push("!".into());
        }
    }
}

fn policy_line(n: &Node, iface: &str, out: &mut Vec<String>) {
    if let Some(p) = n.ns.ip_policy.iter().find(|p| p.iface == iface) {
        out.push(format!(" ip policy route-map {}", p.map));
    }
}

fn route_maps(n: &Node, out: &mut Vec<String>) {
    for m in &n.ns.route_maps {
        out.extend(routemap::lines(m));
    }
}

/// HSRP-raderna under ett gränssnitt, som på Cisco.
fn standby_lines(n: &Node, iface: &str, out: &mut Vec<String>, name: impl Fn(&str) -> String) {
    if n.ns.hsrp.iter().any(|g| g.iface == iface && g.v2) {
        out.push(" standby version 2".into());
    }
    for g in n.ns.hsrp.iter().filter(|g| g.iface == iface) {
        let nr = g.group;
        let vip = g.address.split('/').next().unwrap_or_default();
        out.push(format!(" standby {nr} ip {vip}"));
        if g.priority != crate::hsrp::DEFAULT_PRIORITY {
            out.push(format!(" standby {nr} priority {}", g.priority));
        }
        if g.preempt {
            let delay = match g.preempt_delay {
                0 => String::new(),
                d => format!(" delay minimum {d}"),
            };
            out.push(format!(" standby {nr} preempt{delay}"));
        }
        if g.hello > 0 || g.hold > 0 {
            out.push(format!(
                " standby {nr} timers {} {}",
                g.hello_secs(),
                g.hold_secs()
            ));
        }
        if !g.password.is_empty() {
            out.push(format!(" standby {nr} authentication {}", g.password));
        }
        for t in &g.track {
            out.push(format!(
                " standby {nr} track {} decrement {}",
                name(&t.iface),
                t.decrement
            ));
        }
    }
}

/// VRRP som kommentar (importen läser den).
fn vrrp_lines(t: &Topology, n: &Node, out: &mut Vec<String>, name: impl Fn(&str) -> String) {
    for i in &n.ns.vrrp {
        let mut line = format!(
            "! VRRP {} på {}: {}, prioritet {}",
            i.vrid,
            name(&i.iface),
            i.address,
            i.priority
        );
        if i.nopreempt {
            line.push_str(", ingen preempt");
        }
        if i.advert > 0 {
            line.push_str(&format!(", intervall {}", i.advert));
        }
        if !i.track.is_empty() {
            line.push_str(&format!(", bevakar {}", name_of(t, n.id, &i.track)));
        }
        out.push(line);
    }
}

/// Switchens SVI:er: routingen ligger i routern bredvid.
fn svis(t: &Topology, switch: NodeId, out: &mut Vec<String>) {
    let Some(n) = l3switch::router_of(t, switch).and_then(|r| t.node(r)) else {
        return;
    };
    for svi in l3switch::svis(t, switch) {
        let name = l3switch::iface_name(svi.vid);
        out.push(format!("interface Vlan{}", svi.vid));
        addresses(out, &svi.addrs);
        if let Some(relay) = &n.ns.dhcp_relay
            && relay.ifaces.contains(&name)
        {
            out.push(format!(" ip helper-address {}", relay.server));
        }
        policy_line(n, &name, out);
        standby_lines(n, &name, out, super::switching::vlan_name_of);
        super::acl::group_lines(n, &name, out);
        if svi.down {
            out.push(" shutdown".into());
        }
        out.push("!".into());
    }
    // Efter SVI:erna: raderna kräver att routern finns när de klistras in.
    out.push(
        if n.ns.forwarding {
            "ip routing"
        } else {
            "no ip routing"
        }
        .into(),
    );
    if !n.ns.gateway.is_empty() {
        out.push(format!("ip default-gateway {}", n.ns.gateway));
    }
    out.push("!".into());
    super::acl::config_lines(n, out);
    route_maps(n, out);
    vrrp_lines(t, n, out, super::switching::vlan_name_of);
}

fn eigrp_lines(n: &Node, iface: &str, out: &mut Vec<String>) {
    let Some(e) = &n.ns.eigrp else { return };
    let i = e.iface(iface);
    if i.bandwidth > 0 {
        out.push(format!(" bandwidth {}", i.bandwidth));
    }
    if i.delay > 0 {
        out.push(format!(" delay {}", i.delay));
    }
    if i.hello > 0 {
        out.push(format!(" ip hello-interval eigrp {} {}", e.asn, i.hello));
    }
    if i.hold > 0 {
        out.push(format!(" ip hold-time eigrp {} {}", e.asn, i.hold));
    }
}

fn ospf_lines(n: &Node, iface: &str, out: &mut Vec<String>) {
    let cost =
        n.ns.routing
            .ospf
            .as_ref()
            .and_then(|o| o.ifaces.iter().find(|i| i.iface == iface))
            .map_or(0, |i| i.cost);
    if cost > 0 {
        out.push(format!(" ip ospf cost {cost}"));
    }
    if let Some(o) = &n.ns.routing.ospf
        && o.hello > 0
        && o.ifaces.iter().any(|i| i.iface == iface)
    {
        out.push(format!(" ip ospf hello-interval {}", o.hello));
    }
}

fn dhcp(t: &Topology, n: &Node, out: &mut Vec<String>) {
    let ifaces = crate::frr::interfaces(t, n);
    for s in &n.ns.dhcp_servers {
        let subnet = ifaces
            .iter()
            .find(|(name, _)| *name == s.iface)
            .and_then(|(_, a)| a.iter().find_map(|a| v4(a)));
        let (Some((own, len)), Ok(start), Ok(end)) = (
            subnet,
            s.pool_start.parse::<Ipv4Addr>(),
            s.pool_end.parse::<Ipv4Addr>(),
        ) else {
            out.push(format!(
                "! DHCP-pool på {}: {} - {}",
                s.iface, s.pool_start, s.pool_end
            ));
            continue;
        };
        let (net, mask) = network_of(own, len);
        let first = u32::from(net) + 1;
        let last = u32::from(net) + !u32::from(mask) - 1;
        // Det som inte delas ut, så att raderna ger samma pool igen.
        if u32::from(start) > first {
            out.push(format!(
                "ip dhcp excluded-address {} {}",
                Ipv4Addr::from(first),
                Ipv4Addr::from(u32::from(start) - 1)
            ));
        }
        if u32::from(end) < last {
            out.push(format!(
                "ip dhcp excluded-address {} {}",
                Ipv4Addr::from(u32::from(end) + 1),
                Ipv4Addr::from(last)
            ));
        }
        out.push(format!("ip dhcp pool {}", name_of(t, n.id, &s.iface)));
        out.push(format!(" network {net} {mask}"));
        if !s.gateway.is_empty() {
            out.push(format!(" default-router {}", s.gateway));
        }
        if !s.dns.is_empty() {
            out.push(format!(" dns-server {}", s.dns.join(" ")));
        }
        if s.lease_secs > 0 {
            let l = s.lease_secs;
            out.push(format!(
                " lease {} {} {}",
                l / 86400,
                l % 86400 / 3600,
                l % 3600 / 60
            ));
        }
        out.push("!".into());
    }
}

fn routing(t: &Topology, n: &Node, out: &mut Vec<String>) {
    let ifaces = crate::frr::interfaces(t, n);
    let addr_of = |name: &str| {
        ifaces
            .iter()
            .find(|(i, _)| i == name)
            .and_then(|(_, a)| a.iter().find_map(|a| v4(a)))
    };
    if let Some(o) = &n.ns.routing.ospf {
        out.push("router ospf 1".into());
        if !o.router_id.is_empty() {
            out.push(format!(" router-id {}", o.router_id));
        }
        for i in &o.ifaces {
            let area = if i.area.is_empty() { "0" } else { &i.area };
            match addr_of(&i.iface) {
                Some((a, _)) => out.push(format!(" network {a} 0.0.0.0 area {area}")),
                None => out.push(format!(" ! {} saknar IPv4-adress (area {area})", i.iface)),
            }
            if i.passive {
                out.push(format!(" passive-interface {}", name_of(t, n.id, &i.iface)));
            }
        }
        if o.default_originate {
            out.push(" default-information originate".into());
        }
        if crate::sr::of(n).is_some() {
            out.push(" segment-routing mpls".into());
        }
        out.push("!".into());
    }
    if let Some(b) = &n.ns.routing.bgp {
        out.push(format!("router bgp {}", b.asn));
        if !b.router_id.is_empty() {
            out.push(format!(" bgp router-id {}", b.router_id));
        }
        for x in &b.neighbors {
            out.push(format!(" neighbor {} remote-as {}", x.address, x.remote_as));
            if x.next_hop_self {
                out.push(format!(" neighbor {} next-hop-self", x.address));
            }
            if !x.password.is_empty() {
                out.push(format!(" neighbor {} password {}", x.address, x.password));
            }
        }
        for net in &b.networks {
            match v4(net) {
                Some((a, len)) => out.push(format!(" network {a} mask {}", dotted(len))),
                None => out.push(format!(" network {net}")),
            }
        }
        if b.redistribute_connected {
            out.push(" redistribute connected".into());
        }
        if b.redistribute_ospf {
            out.push(" redistribute ospf".into());
        }
        out.push("!".into());
    }
    if let Some(e) = &n.ns.eigrp {
        out.push(format!("router eigrp {}", e.asn));
        if !e.router_id.is_empty() {
            out.push(format!(" eigrp router-id {}", e.router_id));
        }
        for net in &e.networks {
            if let Some((a, wild)) = crate::eigrp::parse_network(net) {
                out.push(format!(" network {a} {wild}"));
            }
        }
        for p in &e.passive {
            out.push(format!(" passive-interface {}", name_of(t, n.id, p)));
        }
        if e.redistribute_connected {
            out.push(" redistribute connected".into());
        }
        if e.redistribute_static {
            out.push(" redistribute static".into());
        }
        if e.variance > 1 {
            out.push(format!(" variance {}", e.variance));
        }
        if e.maximum_paths > 0 {
            out.push(format!(" maximum-paths {}", e.maximum_paths));
        }
        out.push(" no auto-summary".into());
        out.push("!".into());
    }
    if let Some(r) = &n.ns.routing.rip {
        out.push("router rip".into());
        out.push(" version 2".into());
        if r.update > 0 {
            out.push(format!(" timers basic {}", r.update));
        }
        for i in &r.ifaces {
            if let Some((a, _)) = addr_of(&i.iface) {
                let len = match a.octets()[0] {
                    0..128 => 8,
                    128..192 => 16,
                    _ => 24,
                };
                let line = format!(" network {}", network_of(a, len).0);
                if !out.contains(&line) {
                    out.push(line);
                }
            }
            if i.passive {
                out.push(format!(" passive-interface {}", name_of(t, n.id, &i.iface)));
            }
        }
        out.push("!".into());
    }
    if !n.ns.routing.vrfs.is_empty() {
        out.push("! OSPF/BGP i VRF ställs in i inspektorn.".into());
    }
}

fn router(t: &Topology, n: &Node, out: &mut Vec<String>) {
    for v in &n.ns.vrfs {
        out.push(format!("vrf definition {}", v.name));
        out.push("!".into());
    }
    if !n.ns.forwarding {
        out.push("no ip routing".into());
    }
    if !n.ns.disable_ipv6 && n.ns.forwarding {
        out.push("ipv6 unicast-routing".into());
    }
    for s in &n.ns.nameservers {
        out.push(format!("ip name-server {s}"));
    }
    if !n.ns.domain_name.is_empty() {
        out.push(format!("ip domain-name {}", n.ns.domain_name));
    }
    dhcp(t, n, out);
    interfaces(t, n, out);
    route_maps(n, out);
    super::tunnel::running(n, out);
    routing(t, n, out);
    if !n.ns.gateway.is_empty() {
        out.push(format!("ip route 0.0.0.0 0.0.0.0 {}", n.ns.gateway));
    }
    for r in n.ns.routes.iter().filter(|r| r.vrf.is_empty()) {
        let hop = if r.via.is_empty() {
            name_of(t, n.id, &r.dev)
        } else {
            r.via.clone()
        };
        match v4(&r.dest) {
            Some((a, len)) => out.push(format!("ip route {a} {} {hop}", dotted(len))),
            None => out.push(format!("ipv6 route {} {hop}", r.dest)),
        }
    }
    if !n.ns.gateway6.is_empty() {
        out.push(format!("ipv6 route ::/0 {}", n.ns.gateway6));
    }
    if n.ns.routes.iter().any(|r| !r.vrf.is_empty()) {
        out.push("! statiska rutter i VRF ställs in i inspektorn.".into());
    }
    super::acl::config_lines(n, out);
    if !n.ns.nat_iface.is_empty() {
        let wan = name_of(t, n.id, &n.ns.nat_iface);
        let list = if n.ns.nat_list.is_empty() {
            "1"
        } else {
            &n.ns.nat_list
        };
        out.push(format!(
            "ip nat inside source list {list} interface {wan} overload"
        ));
        for f in &n.ns.forwards {
            let internal = if f.internal == 0 { f.external } else { f.internal };
            out.push(format!(
                "ip nat inside source static {} {} {internal} interface {wan} {}",
                f.proto.program(),
                f.to,
                f.external
            ));
        }
    }
    for (i, r) in n.ns.firewall_rules.iter().enumerate() {
        out.push(format!("! brandvägg: {}", crate::firewall::describe(r, i + 1)));
    }
    for s in &n.ns.ntp_servers {
        out.push(format!("ntp server {s}"));
    }
    if !n.ns.syslog_server.is_empty() {
        out.push(format!("logging host {}", n.ns.syslog_server));
    }
    flow_export_lines(t, n, out);
    vrrp_lines(t, n, out, |i| name_of(t, n.id, i));
    for s in &n.ns.services {
        out.push(format!("! tjänst: {} (ställs in i inspektorn)", s.engine.label()));
    }
}

fn switch(t: &Topology, n: &Node, out: &mut Vec<String>) {
    flow_export_lines(t, n, out);
    let s = &n.switch;
    if s.stp {
        out.push(format!(
            "spanning-tree mode {}",
            if s.rstp { "rapid-pvst" } else { "pvst" }
        ));
        out.push("spanning-tree vlan 1".into());
        if let Some(p) = s.priority {
            out.push(format!("spanning-tree vlan 1 priority {p}"));
        }
        if let Some(d) = s.forward_delay {
            out.push(format!("spanning-tree vlan 1 forward-time {d}"));
        }
        if let Some(m) = &s.mstp {
            out.push(format!("! MSTP: region {}, revision {}", m.region, m.revision));
            for i in &m.instances {
                let vlans: Vec<String> = i.vlans.iter().map(u16::to_string).collect();
                let priority = i.priority.unwrap_or(32768);
                out.push(format!(
                    "! instans {}: vlan {}, prioritet {priority}",
                    i.id,
                    vlans.join(",")
                ));
            }
        }
    }
    if let Some(sn) = &s.snooping {
        if sn.ra_guard {
            out.push("ipv6 nd raguard".into());
        }
        if sn.dhcp6_guard {
            out.push("ipv6 dhcp guard".into());
        }
    }
    if let Some(sn) = s.snooping.as_ref().filter(|s| s.ipv4) {
        out.push("ip dhcp snooping".into());
        if let Some(r) = sn.rate_limit {
            out.push(format!(
                "! högst {r} ARP- och DHCP-paket per sekund från obetrodda portar"
            ));
        }
    }
    for (vid, name) in &s.vlan_names {
        out.push(format!("vlan {vid}"));
        out.push(format!(" name {name}"));
        out.push("!".into());
    }
    interfaces(t, n, out);
    svis(t, n.id, out);
    for (i, m) in s.mirrors.iter().enumerate() {
        for src in &m.sources {
            let direction = match src.direction {
                MirrorDirection::In => "rx",
                MirrorDirection::Out => "tx",
                MirrorDirection::Both => "both",
            };
            out.push(format!(
                "monitor session {} source interface {} {direction}",
                i + 1,
                name_of(t, n.id, &src.port)
            ));
        }
        out.push(format!(
            "monitor session {} destination interface {}",
            i + 1,
            name_of(t, n.id, &m.target)
        ));
    }
    if let Some(d) = &s.dot1x {
        out.push(format!(
            "! 802.1X: managementadress {}, RADIUS-server {}, hemlighet {}",
            d.address, d.server, d.secret
        ));
    }
}

/// Användarna och `line vty`; lösenorden är redan maskerade.
fn ssh_lines(n: &Node, out: &mut Vec<String>) {
    let ssh = &n.ssh;
    if ssh.is_empty() {
        return;
    }
    if !ssh.enable_secret.is_empty() {
        out.push(format!("enable secret {}", ssh.enable_secret));
    }
    for u in &ssh.users {
        // Användare med bara nyckel skrivs efter nycklarna.
        if u.password.is_empty() {
            continue;
        }
        let privilege = if u.privilege == 1 {
            String::new()
        } else {
            format!(" privilege {}", u.privilege)
        };
        out.push(format!("username {}{privilege} secret {}", u.name, u.password));
    }
    // `username NAMN privilege N` för en nyckelanvändare kräver att nyckeln
    // finns, så nycklarna skrivs först.
    let keys: Vec<&crate::model::SshUser> = ssh.users.iter().filter(|u| !u.keys.is_empty()).collect();
    if !keys.is_empty() {
        out.push("ip ssh pubkey-chain".into());
        for u in keys {
            out.push(format!(" username {}", u.name));
            for k in &u.keys {
                out.push("  key-string".into());
                out.push(format!("   {k}"));
                out.push("  exit".into());
            }
            out.push(" exit".into());
        }
        out.push("!".into());
        for u in ssh
            .users
            .iter()
            .filter(|u| u.password.is_empty() && u.privilege != 1)
        {
            out.push(format!("username {} privilege {}", u.name, u.privilege));
        }
    }
    super::aaa::running(&ssh.aaa, out);
    if ssh.scp {
        out.push("ip scp server enable".into());
    }
    for (on, line) in [
        (ssh.netconf, "netconf-yang"),
        (ssh.restconf, "restconf"),
        (ssh.gnmi, "gnxi"),
    ] {
        if on {
            out.push(line.into());
        }
    }
    if ssh.enabled {
        out.push("ip ssh version 2".into());
    }
    out.extend([
        "line vty 0 4".into(),
        " login local".into(),
        format!(" transport input {}", if ssh.enabled { "ssh" } else { "none" }),
        "!".into(),
    ]);
}

/// Enhetens nyckelkedjor och MKA-policyer.
fn mka_lines(n: &Node, out: &mut Vec<String>) {
    for c in &n.mka.chains {
        out.push(format!("key chain {} macsec", c.name));
        if !c.ckn.is_empty() {
            out.push(format!(" key {}", c.ckn));
        }
        if !c.cak.is_empty() {
            out.push(format!("  key-string {}", c.cak));
        }
        out.push("!".into());
    }
    for p in &n.mka.policies {
        out.push(format!("mka policy {}", p.name));
        out.push(format!(" macsec-cipher-suite {}", p.cipher.name()));
        if p.replay {
            out.push(format!(" replay-protection window-size {}", p.window));
        } else {
            out.push(" no replay-protection".into());
        }
        if !p.encrypt {
            out.push(" integrity-only".into());
        }
        out.push("!".into());
    }
}

/// MACsec på kabeln vid porten.
fn macsec_lines(l: &crate::model::Link, node: NodeId, out: &mut Vec<String>) {
    let Some(m) = &l.macsec else { return };
    out.push(" macsec".into());
    if m.cipher != crate::macsec::Cipher::Aes128 {
        out.push(format!(" macsec cipher-suite {}", m.cipher.name()));
    }
    if !m.encrypt {
        out.push(" no macsec encrypt".into());
    }
    if !m.replay {
        out.push(" no macsec replay-protection".into());
    } else if m.window > 0 {
        out.push(format!(" macsec replay-protection window-size {}", m.window));
    }
    let key = if l.a.node != node && !m.cak_b.is_empty() {
        &m.cak_b
    } else {
        &m.cak
    };
    if !key.is_empty() {
        out.push(format!(" mka pre-shared-key ckn {} cak {key}", m.name()));
    }
}

/// Enhetens inställningar som kommandon.
pub fn running_config(t: &Topology, node: NodeId) -> String {
    let mut masked = t.clone();
    mask::topology(&mut masked);
    let Some(n) = masked.node(node) else {
        return crate::i18n::tr("% Enheten finns inte.").into();
    };
    let mut out = vec![
        "! Kommandorad (IOS-lik): ritningens inställningar, hemligheter dolda.".to_string(),
        match n.kind {
            NodeKind::OvsSwitch => "! enhetstyp: switch ovs",
            NodeKind::Switch => "! enhetstyp: switch",
            _ => "! enhetstyp: router",
        }
        .to_string(),
        format!("hostname {}", n.name),
        "!".into(),
    ];
    if n.lldp {
        out.extend(["lldp run".into(), "!".into()]);
    }
    mka_lines(n, &mut out);
    if n.kind.is_switch() {
        switch(&masked, n, &mut out);
    } else {
        router(&masked, n, &mut out);
    }
    if out.last().map(String::as_str) != Some("!") {
        out.push("!".into());
    }
    ssh_lines(n, &mut out);
    out.push("end".into());
    out.join("\n")
}
