//! Junos i set-form till den gemensamma beskrivningen.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use super::device::{Device, Rule, Set, Side, cidr4, cidr6};
use super::junos::{self, Stmt};
use crate::acl::{self, Acl, AclEntry, Action, Addr, Icmp, Ports};
use crate::model::{FirewallAction, FirewallProto, ForwardProto};

const NOT: &str = "stöds inte";
/// Käll-NAT per port: rad, text, källnät och om allt släpps ut.
type Sources = BTreeMap<String, (usize, String, Vec<(Ipv4Addr, u8)>, bool)>;

/// Flest ACL-rader en term får bli.
const MAX_CROSS: usize = 100;

/// Ett enhetsnamn: `ge-0/0/1` blir `gigethernet-ge0/0/1`, `ae0`
/// `port-channel0`. `None` för annat.
fn port_canon(name: &str) -> Option<String> {
    if let Some(n) = name.strip_prefix("ae") {
        return n.parse::<u32>().ok().map(|n| format!("port-channel{n}"));
    }
    let (kind, number) = name.split_once('-')?;
    let ok = !number.is_empty()
        && number.len() <= 12
        && number
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '/' | ':'));
    let full = match kind {
        "ge" => "gigethernet-ge",
        "xe" => "ethernet-xe",
        "et" => "ethernet-et",
        "fe" => "ethernet-fe",
        "mge" => "ethernet-mge",
        _ => return None,
    };
    ok.then(|| format!("{full}{number}"))
}

#[derive(Default)]
struct Unit {
    vlan_id: Option<u16>,
    no: usize,
    /// Vilken gemensam form enheten blev.
    canon: Option<String>,
}

#[derive(Default)]
struct Vlan {
    id: Option<u16>,
    l3: Option<String>,
}

#[derive(Default)]
struct Vrrp {
    vip: Option<IpAddr>,
    priority: Option<u8>,
    preempt: bool,
    advert: u8,
    track: Option<String>,
    no: usize,
    text: String,
}

#[derive(Default)]
struct Pool {
    net: Option<(Ipv4Addr, u8)>,
    low: Option<Ipv4Addr>,
    high: Option<Ipv4Addr>,
    router: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    lease: u32,
    no: usize,
}

#[derive(Default)]
struct Term {
    name: String,
    from: Vec<(Vec<String>, usize)>,
    then: Vec<(Vec<String>, usize)>,
    no: usize,
}

#[derive(Default)]
struct Policy {
    from: String,
    to: String,
    name: String,
    source: Vec<String>,
    dest: Vec<String>,
    apps: Vec<String>,
    then: Option<FirewallAction>,
    log: bool,
    no: usize,
}

#[derive(Default)]
struct NatRule {
    from_zone: String,
    to_zone: String,
    source: Vec<String>,
    dest: Option<String>,
    dest_port: Option<u16>,
    protocol: Option<String>,
    interface: bool,
    pool: Option<String>,
    bad: Vec<(usize, String)>,
    no: usize,
    text: String,
}

#[derive(Default)]
struct BgpGroup {
    internal: Option<bool>,
    peer_as: Option<u32>,
    neighbors: BTreeMap<String, (Option<u32>, usize)>,
    exports: Vec<(String, usize)>,
    vrf: String,
}

#[derive(Default)]
struct State {
    units: BTreeMap<(String, u32), Unit>,
    vlans: BTreeMap<String, Vlan>,
    vrrp: BTreeMap<(String, u32), Vrrp>,
    pools: BTreeMap<String, Pool>,
    groups: BTreeMap<(String, String), BgpGroup>,
    /// Gränssnitt per routinginstans.
    vrf_of: BTreeMap<String, String>,
    /// Filter: namnet, termerna i ordning.
    filters: BTreeMap<String, Vec<Term>>,
    binds: Vec<(String, bool, String, usize, String)>,
    zones: BTreeMap<String, Vec<String>>,
    books: BTreeMap<String, String>,
    policies: Vec<Policy>,
    nat: BTreeMap<(String, String, String), NatRule>,
    nat_pools: BTreeMap<String, (Option<Ipv4Addr>, Option<u16>)>,
    /// (grupp, gränssnitt) för DHCP-servern.
    dhcp_ifaces: Vec<(String, usize)>,
    relay_groups: BTreeMap<String, (Option<String>, Vec<String>, usize)>,
    relay_servers: BTreeMap<String, Vec<Ipv4Addr>>,
    ospf_export: Vec<(String, usize)>,
    policy_from: BTreeMap<String, Vec<(Vec<String>, usize)>>,
    lo_ip: Option<Ipv4Addr>,
    router_id: Option<Ipv4Addr>,
    asn: BTreeMap<String, u32>,
    stp: bool,
    rstp: bool,
    stp_priority: Option<u16>,
    mstp: crate::mstp::Mstp,
    use_mstp: bool,
    isis_area: String,
    isis_system: String,
    isis_levels_off: BTreeSet<u8>,
    host_inbound: bool,
    /// `default-policy permit-all`: det ingen regel matchar släpps igenom.
    default_permit: bool,
    /// Policyrader som inte går att uttrycka: då tas brandväggen inte med alls.
    odd_policy: Vec<(usize, String)>,
}

fn ip4(s: &str) -> Option<Ipv4Addr> {
    s.parse().ok()
}

fn vid(s: &str) -> Option<u16> {
    s.parse().ok().filter(|v| (1..=4094).contains(v))
}

/// `ge-0/0/1.0` i delar. Utan punkt gäller enhet 0.
fn split_unit(s: &str) -> (&str, u32) {
    match s.split_once('.') {
        Some((i, u)) => (i, u.parse().unwrap_or(0)),
        None => (s, 0),
    }
}

impl State {
    /// Den gemensamma formen för ett logiskt gränssnitt.
    fn port(&self, ifu: &str) -> Option<String> {
        let (ifd, unit) = split_unit(ifu);
        if let Some(u) = self.units.get(&(ifd.to_string(), unit))
            && let Some(c) = &u.canon
        {
            return Some(c.clone());
        }
        port_canon(ifd).filter(|_| unit == 0)
    }
}

pub fn parse(file: &str, text: &str) -> (Device, BTreeMap<&'static str, usize>) {
    let read = junos::read(text);
    let mut d = Device::new(file);
    d.ignored = read.ignored;
    for (no, text, why) in read.notes {
        d.note(no, &text, why);
    }
    let mut st = State::default();
    for s in &read.stmts {
        collect(&mut st, s);
    }
    interfaces(&mut d, &mut st, &read.stmts);
    for s in &read.stmts {
        statement(&mut d, &mut st, s);
    }
    finish(&mut d, st);
    if d.src.name.is_empty() && !d.ifs.is_empty() {
        d.src.name = file.to_string();
        d.assumed.push(format!(
            "{file}: inget host-name i inställningen, filens namn används."
        ));
    }
    (d, read.secrets)
}

/// Första varvet: vilka enheter, VLAN och instanser som finns.
fn collect(st: &mut State, s: &Stmt) {
    let w: Vec<&str> = s.p.iter().map(String::as_str).collect();
    match w.as_slice() {
        ["vlans", name, rest @ ..] => {
            let v = st.vlans.entry(name.to_string()).or_default();
            match rest {
                ["vlan-id", n] => v.id = vid(n),
                ["l3-interface", i] => v.l3 = Some(i.to_string()),
                _ => {}
            }
        }
        ["interfaces", ifd, "unit", u, rest @ ..] => {
            let Ok(u) = u.parse() else { return };
            let unit = st.units.entry((ifd.to_string(), u)).or_insert_with(|| Unit {
                no: s.no,
                ..Default::default()
            });
            if let ["vlan-id", v] = rest {
                unit.vlan_id = vid(v);
            }
        }
        ["routing-instances", name, "interface", i] => {
            st.vrf_of.insert(i.to_string(), name.to_string());
        }
        _ => {}
    }
}

/// Gränssnitten: fysiska egenskaper och adresser per enhet.
fn interfaces(d: &mut Device, st: &mut State, stmts: &[Stmt]) {
    // Gemensam form för varje enhet.
    let keys: Vec<(String, u32)> = st.units.keys().cloned().collect();
    let mut tunnels = 0;
    for (ifd, u) in keys {
        let no = st.units[&(ifd.clone(), u)].no;
        let vlan = st.units[&(ifd.clone(), u)].vlan_id;
        let canon = if ifd == "irb" || ifd == "vlan" {
            let name = format!("irb.{u}");
            let alt = format!("vlan.{u}");
            st.vlans
                .values()
                .find(|v| v.l3.as_deref() == Some(&name) || v.l3.as_deref() == Some(&alt))
                .and_then(|v| v.id)
                .map(|id| format!("vlan{id}"))
        } else if ifd.starts_with("gr-") {
            tunnels += 1;
            Some(format!("tunnel{}", tunnels - 1))
        } else {
            port_canon(&ifd).map(|p| match vlan {
                Some(v) if v > 0 => format!("{p}.{u}"),
                _ if u == 0 => p,
                _ => format!("{p}.{u}"),
            })
        };
        if let Some(c) = &canon {
            if ifd.starts_with("gr-") {
                st.units.get_mut(&(ifd.clone(), u)).expect("finns").canon = Some(c.clone());
                continue;
            }
            if c.contains('.') && vlan.is_none() {
                d.note(
                    no,
                    &format!("set interfaces {ifd} unit {u}"),
                    "enheten saknar vlan-id",
                );
                continue;
            }
            let shown = if c.contains('.') || ifd == "irb" || ifd == "vlan" {
                format!("{ifd}.{u}")
            } else {
                ifd.clone()
            };
            if let Some(i) = d.iface(c, &shown, no) {
                if let Some(v) = vlan.filter(|_| c.contains('.')) {
                    i.encap = Some((v, false));
                }
                if let Some(vrf) = st.vrf_of.get(&format!("{ifd}.{u}")) {
                    i.vrf.clone_from(vrf);
                }
            }
        }
        st.units.get_mut(&(ifd, u)).expect("finns").canon = canon;
    }
    for s in stmts {
        let w: Vec<&str> = s.p.iter().map(String::as_str).collect();
        if let ["interfaces", ifd, rest @ ..] = w.as_slice() {
            interface(d, st, s, ifd, rest)
        }
    }
    // Undergränssnitt med samma VLAN som `native-vlan-id` är otaggade.
    let natives: Vec<(String, u16)> = d
        .ifs
        .iter()
        .filter(|i| !i.canon.contains('.'))
        .filter_map(|i| i.native.map(|n| (i.canon.clone(), n)))
        .collect();
    for (p, n) in natives {
        for i in &mut d.ifs {
            if i.parent() == Some(&p)
                && let Some((v, _)) = i.encap
                && v == n
            {
                i.encap = Some((v, true));
            }
        }
    }
}

fn interface(d: &mut Device, st: &mut State, s: &Stmt, ifd: &str, rest: &[&str]) {
    let text = s.text();
    let no = s.no;
    if ifd == "lo0" {
        match rest {
            ["unit", _, "family", "inet", "address", a, ..] => {
                if let Some((ip, _)) = cidr4(a) {
                    st.lo_ip.get_or_insert(ip);
                }
                d.note(no, &text, "Nätlabb har inga loopback-adresser");
            }
            ["unit", _, "family", "iso", "address", a] => {
                // `49.0001.1921.6800.1001.00`
                let parts: Vec<&str> = a.split('.').collect();
                if parts.len() >= 5 && parts.len() <= 9 {
                    let n = parts.len();
                    st.isis_system = parts[n - 4..n - 1].join(".");
                    st.isis_area = parts[..n - 4].join(".");
                } else {
                    d.note(no, &text, "okänd ISO-adress");
                }
            }
            _ => d.note(no, &text, "Nätlabb har inga loopback-gränssnitt"),
        }
        return;
    }
    let is_irb = ifd == "irb" || ifd == "vlan";
    let is_gre = ifd.starts_with("gr-");
    let base = port_canon(ifd);
    if base.is_none() && !is_irb && !is_gre {
        d.note(no, &text, "gränssnittstypen stöds inte");
        return;
    }
    // Enhetens gemensamma form, eller själva porten.
    let (canon, rest) = match rest {
        ["unit", u, rest @ ..] => {
            let Ok(u) = u.parse::<u32>() else {
                d.note(no, &text, NOT);
                return;
            };
            let c = st.units.get(&(ifd.to_string(), u)).and_then(|x| x.canon.clone());
            let Some(c) = c else {
                let why = if is_irb {
                    "inget VLAN har gränssnittet som l3-interface"
                } else {
                    "enheten saknar vlan-id"
                };
                d.note(no, &text, why);
                return;
            };
            (c, rest)
        }
        _ => match &base {
            Some(c) => (c.clone(), rest),
            None => {
                d.note(no, &text, NOT);
                return;
            }
        },
    };
    if is_gre {
        gre(d, s, &canon, rest);
        return;
    }
    let shown = match canon.split_once('.') {
        Some((_, u)) => format!("{ifd}.{u}"),
        None if is_irb => format!("{ifd}.{canon}"),
        None => ifd.to_string(),
    };
    let Some(i) = d.iface(&canon, &shown, no) else {
        d.note(no, &text, "för många gränssnitt");
        return;
    };
    match rest {
        [] | ["unit", ..] => {}
        ["description", t @ ..] => i.desc = t.join(" ").chars().take(80).collect(),
        ["disable"] => i.shutdown = true,
        ["mtu", _] => d.note(no, &text, "räknar Ethernet-huvudet; bara family inet mtu används"),
        ["vlan-tagging" | "flexible-vlan-tagging"] | ["encapsulation", ..] | ["vlan-id", _] => d.ignored += 1,
        ["native-vlan-id", v] => i.native = vid(v),
        ["gigether-options" | "ether-options", "802.3ad", ae] => {
            match ae.strip_prefix("ae").and_then(|n| n.parse().ok()) {
                Some(n) => i.group = Some((n, true)),
                None => d.note(no, &text, NOT),
            }
        }
        ["aggregated-ether-options", "lacp", "active" | "passive"] => {
            i.group = i.group.map(|g| (g.0, false));
            let n = i.number("port-channel");
            if let Some(n) = n {
                // Portarna i buntet kan stå efter; markeras i `finish`.
                i.lines.push(super::parse::Line {
                    no,
                    text: format!("lacp {n}"),
                });
            }
        }
        ["aggregated-ether-options", "link-speed" | "minimum-links", ..] => d.ignored += 1,
        ["family", "inet"] | ["family", "inet6"] => i.routed = true,
        ["family", "inet", "address", a, more @ ..] => {
            i.routed = true;
            match cidr4(a) {
                Some(ip) => {
                    if !i.ips.contains(&ip) {
                        i.ips.push(ip);
                    }
                    address_extra(d, st, s, &canon, more);
                }
                None => d.note(no, &text, "okänd adress"),
            }
        }
        ["family", "inet6", "address", a, more @ ..] => {
            i.routed = true;
            match cidr6(a) {
                Some(a) => {
                    if !i.v6.contains(&a) {
                        i.v6.push(a);
                    }
                    address_extra(d, st, s, &canon, more);
                }
                None => d.note(no, &text, "okänd adress"),
            }
        }
        ["family", "inet", "dhcp" | "dhcp-client", ..] => {
            i.routed = true;
            i.dhcp = true;
        }
        ["family", "inet" | "inet6", "mtu", m] => match m.parse() {
            Ok(m) if (576..=9216).contains(&m) => i.mtu = Some(m),
            _ => d.note(no, &text, "okänd MTU"),
        },
        ["family", "inet", "filter", dir @ ("input" | "output"), f] => {
            st.binds
                .push((canon.clone(), *dir == "output", f.to_string(), no, text.clone()));
            i.wanted = true;
        }
        ["family", "inet6", "filter", ..] => d.note(no, &text, "IPv6-filter stöds inte"),
        ["family", "iso", ..] | ["family", "mpls", ..] => d.ignored += 1,
        ["family", "ethernet-switching"] => i.switchport = true,
        ["family", "ethernet-switching", "interface-mode" | "port-mode", m] => {
            i.switchport = true;
            match *m {
                "trunk" => i.trunk = true,
                "access" => i.explicit_access = true,
                _ => d.note(no, &text, NOT),
            }
        }
        ["family", "ethernet-switching", "native-vlan-id", v] => {
            i.switchport = true;
            i.native = vid(v);
        }
        ["family", "ethernet-switching", "vlan", "members", m] => {
            i.switchport = true;
            if *m == "all" {
                i.lines.push(super::parse::Line {
                    no,
                    text: "all".into(),
                });
                return;
            }
            let ids: Option<Vec<u16>> = if let Some(v) = st.vlans.get(*m) {
                v.id.map(|v| vec![v])
            } else if let Some((a, b)) = m.split_once('-') {
                vid(a)
                    .zip(vid(b))
                    .filter(|(a, b)| a <= b)
                    .map(|(a, b)| (a..=b).collect())
            } else {
                vid(m).map(|v| vec![v])
            };
            match ids {
                Some(ids) => i.allowed.get_or_insert_default().extend(ids),
                None => d.note(no, &text, "okänt VLAN"),
            }
        }
        _ => d.note(no, &text, NOT),
    }
}

/// Det som står efter en adress: `primary` och `vrrp-group`.
fn address_extra(d: &mut Device, st: &mut State, s: &Stmt, port: &str, more: &[&str]) {
    match more {
        [] | ["primary" | "preferred"] => {}
        ["vrrp-group" | "vrrp-inet6-group", g, rest @ ..] => {
            let Ok(g) = g.parse::<u32>() else {
                d.note(s.no, &s.text(), NOT);
                return;
            };
            let tracked = match rest {
                ["track", "interface", i, ..] => st.port(i),
                _ => None,
            };
            let v = st.vrrp.entry((port.to_string(), g)).or_insert_with(|| Vrrp {
                preempt: true,
                no: s.no,
                text: s.text(),
                ..Default::default()
            });
            match rest {
                [] => {}
                ["virtual-address" | "virtual-inet6-address", a] => v.vip = a.parse().ok(),
                ["virtual-link-local-address", _] => d.ignored += 1,
                ["priority", p] => v.priority = p.parse().ok(),
                ["preempt", ..] => v.preempt = true,
                ["no-preempt"] => v.preempt = false,
                ["accept-data"] => d.ignored += 1,
                ["advertise-interval", n] => v.advert = n.parse().unwrap_or(0),
                ["track", "interface", ..] => {
                    v.track = tracked;
                    d.note(
                        s.no,
                        &s.text(),
                        "Nätlabb bevakar porten men sänker inte prioriteten med ett tal",
                    );
                }
                _ => d.note(s.no, &s.text(), NOT),
            }
        }
        _ => d.note(s.no, &s.text(), NOT),
    }
}

fn gre(d: &mut Device, s: &Stmt, canon: &str, rest: &[&str]) {
    let at = match d
        .items
        .iter()
        .position(|i| matches!(&i.set, Set::Gre(g) if g.name == canon))
    {
        Some(at) => at,
        None => {
            d.item(
                s.no,
                &s.text(),
                Set::Gre(crate::gre::Gre {
                    name: canon.to_string(),
                    ..Default::default()
                }),
            );
            d.items.len().saturating_sub(1)
        }
    };
    let Some(Set::Gre(g)) = d.items.get_mut(at).map(|i| &mut i.set) else {
        return;
    };
    match rest {
        ["tunnel", "source", a] => g.local = a.to_string(),
        ["tunnel", "destination", a] => g.remote = a.to_string(),
        ["tunnel", "key", n] => g.key = n.parse().unwrap_or(0),
        ["family", "inet", "address", a] => g.address = a.to_string(),
        ["family", "inet", "mtu", m] => g.mtu = m.parse().unwrap_or(0),
        ["family", "inet"] | [] => {}
        _ => d.note(s.no, &s.text(), NOT),
    }
}

/// Andra varvet: allt utom gränssnitten.
fn statement(d: &mut Device, st: &mut State, s: &Stmt) {
    let w: Vec<&str> = s.p.iter().map(String::as_str).collect();
    let (no, text) = (s.no, s.text());
    match w.as_slice() {
        ["interfaces", ..] => {}
        ["version", ..] | ["chassis", ..] => d.ignored += 1,
        ["system", rest @ ..] => system(d, st, s, rest),
        ["vlans", _, "vlan-id" | "l3-interface", _] => {}
        ["vlans", name, "description", ..] => {
            let _ = name;
            d.ignored += 1;
        }
        ["vlans", ..] => d.note(no, &text, NOT),
        ["snmp", ..] => d.note(no, &text, "SNMP sätts upp i Nätlabbs inspektor"),
        ["routing-options", rest @ ..] => routing_options(d, st, s, "", rest),
        ["protocols", rest @ ..] => protocols(d, st, s, "", rest),
        ["routing-instances", name, rest @ ..] => match rest {
            ["instance-type", "virtual-router" | "vrf"] => d.item(no, &text, Set::Vrf(name.to_string())),
            ["instance-type", _] => d.note(no, &text, "bara virtual-router och vrf stöds"),
            ["interface", _] => {}
            [
                "route-distinguisher" | "vrf-target" | "vrf-import" | "vrf-export" | "vrf-table-label",
                ..,
            ] => d.note(no, &text, "L3VPN importeras inte"),
            ["routing-options", r @ ..] => routing_options(d, st, s, name, r),
            ["protocols", r @ ..] => protocols(d, st, s, name, r),
            _ => d.note(no, &text, NOT),
        },
        ["firewall", "family", "inet", "filter", f, "term", t, rest @ ..]
        | ["firewall", "filter", f, "term", t, rest @ ..] => {
            let terms = st.filters.entry(f.to_string()).or_default();
            let at = match terms.iter().position(|x| x.name == *t) {
                Some(at) => at,
                None if terms.len() < 1000 => {
                    terms.push(Term {
                        name: t.to_string(),
                        no,
                        ..Default::default()
                    });
                    terms.len() - 1
                }
                None => return,
            };
            let term = &mut terms[at];
            match rest {
                ["from", r @ ..] => term.from.push((r.iter().map(|x| x.to_string()).collect(), no)),
                ["then", r @ ..] => term.then.push((r.iter().map(|x| x.to_string()).collect(), no)),
                _ => d.note(no, &text, NOT),
            }
        }
        ["firewall", ..] => d.note(no, &text, NOT),
        ["policy-options", "policy-statement", p, rest @ ..] => {
            st.policy_from
                .entry(p.to_string())
                .or_default()
                .push((rest.iter().map(|x| x.to_string()).collect(), no));
        }
        ["policy-options", ..] => d.note(no, &text, NOT),
        ["security", rest @ ..] => security(d, st, s, rest),
        ["forwarding-options", "dhcp-relay", rest @ ..] => match rest {
            ["server-group", g, ip] => match ip4(ip) {
                Some(ip) => st.relay_servers.entry(g.to_string()).or_default().push(ip),
                None => d.note(no, &text, NOT),
            },
            ["group", g, "active-server-group", sg] => {
                st.relay_groups
                    .entry(g.to_string())
                    .or_insert((None, Vec::new(), no))
                    .0 = Some(sg.to_string())
            }
            ["group", g, "interface", i] => st
                .relay_groups
                .entry(g.to_string())
                .or_insert((None, Vec::new(), no))
                .1
                .push(i.to_string()),
            _ => d.note(no, &text, NOT),
        },
        [
            "access",
            "address-assignment",
            "pool",
            name,
            "family",
            "inet",
            rest @ ..,
        ] => {
            let p = st.pools.entry(name.to_string()).or_insert_with(|| Pool {
                no,
                ..Default::default()
            });
            match rest {
                ["network", n] => p.net = cidr4(n),
                ["range", _, "low", a] => p.low = p.low.or(ip4(a)),
                ["range", _, "high", a] => p.high = p.high.or(ip4(a)),
                ["dhcp-attributes", "router", a] => p.router = ip4(a),
                ["dhcp-attributes", "name-server", a] => p.dns.extend(ip4(a)),
                ["dhcp-attributes", "maximum-lease-time", n] => p.lease = n.parse().unwrap_or(0),
                _ => d.note(no, &text, NOT),
            }
        }
        _ => d.note(no, &text, NOT),
    }
}

fn system(d: &mut Device, st: &mut State, s: &Stmt, rest: &[&str]) {
    let (no, text) = (s.no, s.text());
    match rest {
        ["host-name", n] => d.src.name = n.to_string(),
        ["domain-name", n] => d.item(no, &text, Set::DomainName(n.to_string())),
        ["name-server", a] => match a.parse() {
            Ok(a) => d.item(no, &text, Set::Nameserver(a)),
            Err(_) => d.note(no, &text, "okänd adress"),
        },
        ["ntp", "server", a, ..] => match ip4(a) {
            Some(a) => d.item(no, &text, Set::Ntp(a)),
            None => d.note(no, &text, "bara IPv4-adresser"),
        },
        ["syslog", "host", h, ..] => match ip4(h) {
            Some(a) => d.item(no, &text, Set::Syslog(a)),
            None => d.note(no, &text, "bara IPv4-adresser"),
        },
        ["syslog", ..] | ["login", ..] | ["time-zone", ..] | ["processes", ..] | ["commit", ..] => {
            d.ignored += 1
        }
        ["ntp", ..] => d.ignored += 1,
        ["services", "dhcp-local-server", "group", _, "interface", i, ..] => {
            st.dhcp_ifaces.push((i.to_string(), no));
        }
        ["services", "dhcp", "pool", net, r @ ..] => {
            let p = st.pools.entry(format!("legacy {net}")).or_insert_with(|| Pool {
                net: cidr4(net),
                no,
                ..Default::default()
            });
            match r {
                ["address-range", "low", a] => p.low = ip4(a),
                ["address-range", "high", a] => p.high = ip4(a),
                ["router", a] => p.router = ip4(a),
                ["name-server", a] => p.dns.extend(ip4(a)),
                ["default-lease-time" | "maximum-lease-time", n] => p.lease = n.parse().unwrap_or(0),
                _ => d.note(no, &text, NOT),
            }
        }
        [
            "services",
            "ssh" | "netconf" | "web-management" | "telnet" | "ftp",
            ..,
        ] => d.ignored += 1,
        ["root-authentication", ..] => d.ignored += 1,
        _ => d.note(no, &text, NOT),
    }
}

fn routing_options(d: &mut Device, st: &mut State, s: &Stmt, vrf: &str, rest: &[&str]) {
    let (no, text) = (s.no, s.text());
    match rest {
        ["router-id", a] => match ip4(a) {
            Some(a) => st.router_id = Some(a),
            None => d.note(no, &text, "okänt router-id"),
        },
        ["autonomous-system", n, ..] => match n.parse() {
            Ok(n) if n > 0 => {
                st.asn.insert(vrf.to_string(), n);
            }
            _ => d.note(no, &text, "okänt AS-nummer"),
        },
        ["static", "route", dest, r @ ..] | ["rib", _, "static", "route", dest, r @ ..] => {
            static_route(d, st, s, vrf, dest, r)
        }
        ["forwarding-table", ..] | ["static", "defaults", ..] => d.ignored += 1,
        _ => d.note(no, &text, NOT),
    }
}

fn static_route(d: &mut Device, st: &mut State, s: &Stmt, vrf: &str, dest: &str, rest: &[&str]) {
    let (no, text) = (s.no, s.text());
    let dest = if let Some(x) = cidr4(dest) {
        format!("{}/{}", x.0, x.1)
    } else if let Some(x) = cidr6(dest) {
        x
    } else {
        d.note(no, &text, "okänt mål");
        return;
    };
    match rest {
        ["next-hop", h] => {
            let (via, port) = match h.parse::<IpAddr>() {
                Ok(a) => (Some(a), None),
                Err(_) => (None, st.port(h)),
            };
            if via.is_none() && port.is_none() {
                d.note(no, &text, "okänt nästa hopp");
                return;
            }
            d.item(
                no,
                &text,
                Set::Route {
                    dest,
                    via,
                    port,
                    vrf: vrf.into(),
                },
            );
        }
        ["discard" | "reject", ..] => d.note(no, &text, "svarta hål-rutter stöds inte"),
        ["preference" | "metric" | "qualified-next-hop" | "tag", ..] => {
            d.note(no, &text, "avstånd och reservhopp stöds inte")
        }
        _ => d.note(no, &text, NOT),
    }
}

fn protocols(d: &mut Device, st: &mut State, s: &Stmt, vrf: &str, rest: &[&str]) {
    let (no, text) = (s.no, s.text());
    match rest {
        ["ospf" | "ospf3", "area", area, "interface", i, r @ ..] => {
            let ports: Vec<String> = if *i == "all" {
                d.ifs
                    .iter()
                    .filter(|x| x.addressed() && x.vrf == vrf)
                    .map(|x| x.canon.clone())
                    .collect()
            } else {
                st.port(i).into_iter().collect()
            };
            if ports.is_empty() {
                if i.starts_with("lo0") {
                    d.note(no, &text, "Nätlabb har inga loopback-gränssnitt");
                } else {
                    d.note(no, &text, "okänt gränssnitt");
                }
                return;
            }
            let (mut cost, mut passive, mut hello) = (0, false, None);
            match r {
                [] => {}
                ["passive", ..] => passive = true,
                ["metric", m] => cost = m.parse().unwrap_or(0),
                ["hello-interval", h] => hello = h.parse().ok(),
                ["interface-type", t] if *t != "p2p" => {}
                ["interface-type", _] => {
                    d.note(no, &text, "nätverkstypen i OSPF går inte att välja");
                    return;
                }
                _ => {
                    d.note(no, &text, NOT);
                    return;
                }
            }
            let area = if *area == "0.0.0.0" {
                "0".into()
            } else {
                area.to_string()
            };
            for port in ports {
                if let Some(x) = d.ifs.iter_mut().find(|x| x.canon == port) {
                    x.wanted = true;
                }
                d.item(
                    no,
                    &text,
                    Set::OspfIface {
                        vrf: vrf.into(),
                        port,
                        area: area.clone(),
                        cost,
                        passive,
                        hello,
                    },
                );
            }
        }
        ["ospf" | "ospf3", "export", p] => st.ospf_export.push((p.to_string(), no)),
        ["ospf" | "ospf3", "traceoptions" | "reference-bandwidth", ..] => d.note(no, &text, NOT),
        ["ospf" | "ospf3", ..] => d.note(no, &text, NOT),
        ["isis", "interface", i, r @ ..] => {
            let Some(port) = st.port(i) else {
                if i.starts_with("lo0") {
                    d.ignored += 1;
                } else {
                    d.note(no, &text, "okänt gränssnitt");
                }
                return;
            };
            let (mut level, mut metric, mut passive) = (String::new(), 0, false);
            match r {
                [] | ["point-to-point"] => {
                    if r == ["point-to-point"] {
                        d.note(no, &text, "nätverkstypen går inte att välja");
                    }
                }
                ["passive"] => passive = true,
                ["level", l, "metric", m] => {
                    level = l.to_string();
                    metric = m.parse().unwrap_or(0);
                }
                ["level", _] => {}
                ["level", l, "disable"] => level = if *l == "1" { "2".into() } else { "1".into() },
                _ => {
                    d.note(no, &text, NOT);
                    return;
                }
            }
            if let Some(x) = d.ifs.iter_mut().find(|x| x.canon == port) {
                x.wanted = true;
            }
            d.item(
                no,
                &text,
                Set::IsisIface {
                    port,
                    level,
                    metric,
                    passive,
                },
            );
        }
        ["isis", "level", l, "disable"] => {
            st.isis_levels_off.extend(l.parse::<u8>().ok());
        }
        ["isis", ..] => d.note(no, &text, NOT),
        ["bgp", "group", g, r @ ..] => {
            let group = st
                .groups
                .entry((vrf.to_string(), g.to_string()))
                .or_insert_with(|| BgpGroup {
                    vrf: vrf.into(),
                    ..Default::default()
                });
            match r {
                [] => {}
                ["type", t] => group.internal = Some(*t == "internal"),
                ["peer-as", n] => group.peer_as = n.parse().ok(),
                ["neighbor", a] => {
                    group.neighbors.entry(a.to_string()).or_insert((None, no));
                }
                ["neighbor", a, "peer-as", n] => {
                    group.neighbors.entry(a.to_string()).or_insert((None, no)).0 = n.parse().ok()
                }
                ["neighbor", a, "description", ..] => {
                    group.neighbors.entry(a.to_string()).or_insert((None, no));
                }
                ["export", p] => group.exports.push((p.to_string(), no)),
                ["description", ..] => d.ignored += 1,
                ["cluster", _] => d.note(no, &text, "route reflector stöds inte"),
                _ => d.note(no, &text, NOT),
            }
        }
        ["bgp", ..] => d.note(no, &text, NOT),
        ["lldp", "interface", ..] => d.item(no, &text, Set::Lldp),
        ["lldp-med", ..] => d.ignored += 1,
        ["rstp", r @ ..] | ["stp", r @ ..] | ["mstp", r @ ..] => {
            st.stp = true;
            st.rstp |= rest[0] != "stp";
            st.use_mstp |= rest[0] == "mstp";
            match r {
                [] | ["interface", ..] => {}
                ["bridge-priority", p] => st.stp_priority = priority(p),
                ["configuration-name", n] => st.mstp.region = n.to_string(),
                ["revision-level", n] => st.mstp.revision = n.parse().unwrap_or(0),
                ["msti", i, x @ ..] => {
                    let Ok(id) = i.parse::<u16>() else {
                        d.note(no, &text, NOT);
                        return;
                    };
                    let at = match st.mstp.instances.iter().position(|m| m.id == id) {
                        Some(at) => at,
                        None => {
                            st.mstp.instances.push(crate::mstp::Instance {
                                id,
                                vlans: Vec::new(),
                                priority: None,
                            });
                            st.mstp.instances.len() - 1
                        }
                    };
                    let inst = &mut st.mstp.instances[at];
                    match x {
                        ["vlan", v] => {
                            let ids: Vec<u16> = match v.split_once('-') {
                                Some((a, b)) => match vid(a).zip(vid(b)) {
                                    Some((a, b)) if a <= b => (a..=b).collect(),
                                    _ => Vec::new(),
                                },
                                None => st
                                    .vlans
                                    .get(*v)
                                    .and_then(|v| v.id)
                                    .or_else(|| vid(v))
                                    .into_iter()
                                    .collect(),
                            };
                            inst.vlans.extend(ids);
                        }
                        ["bridge-priority", p] => inst.priority = priority(p),
                        _ => d.note(no, &text, NOT),
                    }
                }
                _ => d.note(no, &text, NOT),
            }
        }
        ["vstp", ..] => d.note(no, &text, "VSTP stöds inte"),
        _ => d.note(no, &text, NOT),
    }
}

/// `32k` eller `32768`.
fn priority(p: &str) -> Option<u16> {
    let n = match p.strip_suffix('k') {
        Some(k) => k.parse::<u32>().ok()?.checked_mul(1024)?,
        None => p.parse().ok()?,
    };
    u16::try_from(n).ok().filter(|n| n % 4096 == 0 && *n <= 61440)
}

fn security(d: &mut Device, st: &mut State, s: &Stmt, rest: &[&str]) {
    let (no, text) = (s.no, s.text());
    match rest {
        ["zones", "security-zone", z, r @ ..] => {
            let ports = st.zones.entry(z.to_string()).or_default();
            match r {
                [] => {}
                ["interfaces", i, more @ ..] => {
                    ports.push(i.to_string());
                    if !more.is_empty() {
                        st.host_inbound = true;
                    }
                }
                ["address-book", "address", n, p] => {
                    st.books.insert(n.to_string(), p.to_string());
                }
                ["host-inbound-traffic", ..] => st.host_inbound = true,
                _ => d.note(no, &text, NOT),
            }
        }
        ["address-book", _, "address", n, p] => {
            st.books.insert(n.to_string(), p.to_string());
        }
        ["address-book", _, "attach", ..] => d.ignored += 1,
        ["policies", "from-zone", f, "to-zone", t, "policy", p, r @ ..] => {
            let at = match st
                .policies
                .iter()
                .position(|x| x.from == *f && x.to == *t && x.name == *p)
            {
                Some(at) => at,
                None if st.policies.len() < 1000 => {
                    st.policies.push(Policy {
                        from: f.to_string(),
                        to: t.to_string(),
                        name: p.to_string(),
                        no,
                        ..Default::default()
                    });
                    st.policies.len() - 1
                }
                None => return,
            };
            let x = &mut st.policies[at];
            match r {
                ["match", "source-address", a] => x.source.push(a.to_string()),
                ["match", "destination-address", a] => x.dest.push(a.to_string()),
                ["match", "application", a] => x.apps.push(a.to_string()),
                ["then", "permit"] => x.then = Some(FirewallAction::Allow),
                ["then", "deny"] => x.then = Some(FirewallAction::Deny),
                ["then", "reject"] => x.then = Some(FirewallAction::Reject),
                ["then", "log", ..] => x.log = true,
                ["then", "count"] => d.ignored += 1,
                _ => {
                    // Okänt villkor: hela regeluppsättningen blir osäker.
                    x.apps.push(format!("?{}", r.join(" ")));
                }
            }
        }
        ["policies", "default-policy", "deny-all"] => {}
        ["policies", "default-policy", "permit-all"] => st.default_permit = true,
        ["policies", ..] => st.odd_policy.push((no, format!("\"{text}\" stöds inte"))),
        ["nat", "source", "pool", ..] => d.note(no, &text, "adresspooler för käll-NAT stöds inte"),
        ["nat", "destination", "pool", p, r @ ..] => {
            let pool = st.nat_pools.entry(p.to_string()).or_default();
            match r {
                ["address", a] => pool.0 = ip4(a.strip_suffix("/32").unwrap_or(a)),
                ["address", "port", n] | ["port", n] => pool.1 = n.parse().ok(),
                _ => d.note(no, &text, NOT),
            }
        }
        ["nat", kind @ ("source" | "destination"), "rule-set", rs, r @ ..] => {
            let kind = kind.to_string();
            match r {
                ["from", "zone", z] => {
                    st.nat
                        .entry((kind, rs.to_string(), String::new()))
                        .or_default()
                        .from_zone = z.to_string();
                }
                ["to", "zone", z] => {
                    st.nat
                        .entry((kind, rs.to_string(), String::new()))
                        .or_default()
                        .to_zone = z.to_string();
                }
                ["rule", rule, x @ ..] => {
                    let n = st
                        .nat
                        .entry((kind, rs.to_string(), rule.to_string()))
                        .or_default();
                    if n.no == 0 {
                        n.no = no;
                        n.text = text.clone();
                    }
                    match x {
                        ["match", "source-address", a] => n.source.push(a.to_string()),
                        ["match", "destination-address", a] => n.dest = Some(a.to_string()),
                        ["match", "destination-port", p] => n.dest_port = p.parse().ok(),
                        ["match", "protocol", p] => n.protocol = Some(p.to_string()),
                        ["then", "source-nat", "interface"] => n.interface = true,
                        ["then", "destination-nat", "pool", p] => n.pool = Some(p.to_string()),
                        _ => n.bad.push((no, text.clone())),
                    }
                }
                _ => d.note(no, &text, NOT),
            }
        }
        _ => d.note(no, &text, NOT),
    }
}

/// Protokollnamnet som nummer.
fn proto_number(s: &str) -> Option<u8> {
    Some(match s {
        "icmp" => 1,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "ospf" => 89,
        _ => s.parse().ok()?,
    })
}

fn port_number(s: &str) -> Option<u16> {
    Some(match s {
        "ssh" => 22,
        "telnet" => 23,
        "smtp" => 25,
        "domain" => 53,
        "http" => 80,
        "ntp" => 123,
        "snmp" => 161,
        "bgp" => 179,
        "https" => 443,
        _ => s.parse().ok()?,
    })
}

fn ports_of(values: &[String]) -> Option<Vec<Ports>> {
    if values.is_empty() {
        return Some(Vec::new());
    }
    let mut single = Vec::new();
    let mut ranges = Vec::new();
    for v in values {
        match v.split_once('-') {
            Some((a, b)) if a.chars().all(|c| c.is_ascii_digit()) => {
                ranges.push(Ports::Range(a.parse().ok()?, b.parse().ok()?))
            }
            _ => single.push(port_number(v)?),
        }
    }
    if !single.is_empty() {
        ranges.push(Ports::Eq(single));
    }
    Some(ranges)
}

/// Ett filter som access-lista. `Err` med rad och orsak om något inte går
/// att uttrycka exakt.
fn filter_acl(name: &str, terms: &[Term]) -> Result<(Acl, bool), (usize, String)> {
    let mut entries: Vec<AclEntry> = Vec::new();
    let mut discard = false;
    if !acl::name_ok(name) {
        return Err((
            terms.first().map_or(0, |t| t.no),
            "namnet går inte att använda".into(),
        ));
    }
    for t in terms {
        let fail = |no: usize, what: String| (no, format!("term {}: {what}", t.name));
        let mut src = Vec::new();
        let mut dst = Vec::new();
        let mut protos = Vec::new();
        let mut sports = Vec::new();
        let mut dports = Vec::new();
        let mut established = false;
        let mut icmps = Vec::new();
        for (f, no) in &t.from {
            let w: Vec<&str> = f.iter().map(String::as_str).collect();
            match w.as_slice() {
                ["source-address" | "destination-address" | "address", a] if w[0] != "address" => {
                    let ip = cidr4(a)
                        .or_else(|| ip4(a).map(|a| (a, 32)))
                        .ok_or_else(|| fail(*no, "okänd adress".into()))?;
                    let wild = u32::MAX.checked_shr(u32::from(ip.1)).unwrap_or(0);
                    let addr = Addr {
                        ip: Ipv4Addr::from(u32::from(ip.0) & !wild),
                        wild: Ipv4Addr::from(wild),
                    };
                    if w[0] == "source-address" {
                        src.push(addr);
                    } else {
                        dst.push(addr);
                    }
                }
                ["protocol", p] => {
                    protos.push(proto_number(p).ok_or_else(|| fail(*no, "okänt protokoll".into()))?)
                }
                ["source-port", p] => sports.push(p.to_string()),
                ["destination-port", p] => dports.push(p.to_string()),
                ["tcp-established"] => established = true,
                ["icmp-type", k] => {
                    let kind = match *k {
                        "echo-request" => 8,
                        "echo-reply" => 0,
                        "unreachable" => 3,
                        "time-exceeded" => 11,
                        _ => k.parse().map_err(|_| fail(*no, "okänd ICMP-typ".into()))?,
                    };
                    icmps.push(Icmp { kind, code: None });
                }
                _ => {
                    return Err(fail(
                        *no,
                        format!("villkoret \"from {}\" går inte att uttrycka", f.join(" ")),
                    ));
                }
            }
        }
        let mut action = None;
        let mut log = false;
        for (a, no) in &t.then {
            let w: Vec<&str> = a.iter().map(String::as_str).collect();
            match w.as_slice() {
                ["accept"] => action = Some(Action::Permit),
                ["reject", ..] => action = Some(Action::Deny),
                ["discard"] => {
                    discard = true;
                    action = Some(Action::Deny);
                }
                ["log" | "syslog"] => log = true,
                ["count", _] | ["sample"] => {}
                _ => {
                    return Err(fail(
                        *no,
                        format!("\"then {}\" går inte att uttrycka", a.join(" ")),
                    ));
                }
            }
        }
        // En term utan `then` släpper igenom (Junos).
        let action = action.unwrap_or(Action::Permit);
        if (!sports.is_empty() || !dports.is_empty()) && !protos.iter().all(|p| *p == 6 || *p == 17)
            || (!sports.is_empty() || !dports.is_empty()) && protos.is_empty()
        {
            return Err(fail(t.no, "portar utan protocol tcp eller udp".into()));
        }
        if (established && protos != [6]) || (!icmps.is_empty() && protos != [1]) {
            return Err(fail(t.no, "kräver protocol tcp eller icmp".into()));
        }
        let sports = ports_of(&sports).ok_or_else(|| fail(t.no, "okänd port".into()))?;
        let dports = ports_of(&dports).ok_or_else(|| fail(t.no, "okänd port".into()))?;
        let one = |v: Vec<Addr>| if v.is_empty() { vec![Addr::ANY] } else { v };
        let ones = |v: Vec<Ports>| {
            if v.is_empty() {
                vec![None]
            } else {
                v.into_iter().map(Some).collect()
            }
        };
        let (src, dst) = (one(src), one(dst));
        let protos = if protos.is_empty() { vec![0] } else { protos };
        let (sports, dports) = (ones(sports), ones(dports));
        let icmps: Vec<Option<Icmp>> = if icmps.is_empty() {
            vec![None]
        } else {
            icmps.into_iter().map(Some).collect()
        };
        if src.len() * dst.len() * protos.len() * sports.len() * dports.len() * icmps.len() > MAX_CROSS {
            return Err(fail(t.no, "för många kombinationer".into()));
        }
        for s in &src {
            for d in &dst {
                for p in &protos {
                    for sp in &sports {
                        for (dp, icmp) in dports.iter().flat_map(|d| icmps.iter().map(move |i| (d, *i))) {
                            entries.push(AclEntry {
                                seq: (entries.len() as u32 + 1) * 10,
                                action,
                                proto: *p,
                                src: *s,
                                src_port: sp.clone(),
                                dst: *d,
                                dst_port: dp.clone(),
                                established,
                                icmp,
                                log,
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
        if entries.len() > 500 {
            return Err(fail(t.no, "för många rader".into()));
        }
    }
    Ok((
        Acl {
            name: name.into(),
            extended: true,
            entries,
        },
        discard,
    ))
}

/// Junos inbyggda applikationer.
fn application(name: &str) -> Option<(FirewallProto, u16)> {
    Some(match name {
        "any" => (FirewallProto::Any, 0),
        "junos-http" => (FirewallProto::Tcp, 80),
        "junos-https" => (FirewallProto::Tcp, 443),
        "junos-ssh" => (FirewallProto::Tcp, 22),
        "junos-telnet" => (FirewallProto::Tcp, 23),
        "junos-smtp" => (FirewallProto::Tcp, 25),
        "junos-dns-udp" => (FirewallProto::Udp, 53),
        "junos-dns-tcp" => (FirewallProto::Tcp, 53),
        "junos-ntp" => (FirewallProto::Udp, 123),
        "junos-icmp-all" => (FirewallProto::Icmp, 0),
        _ => return None,
    })
}

fn finish(d: &mut Device, mut st: State) {
    // VLAN-namn och uppbyggnaden av trunkar.
    for (name, v) in &st.vlans {
        match v.id {
            Some(id) if name != "default" => d.item(0, "", Set::VlanName(id, name.clone())),
            Some(_) => {}
            None => d.note(0, &format!("set vlans {name}"), "VLAN utan vlan-id"),
        }
    }
    let all_vlans: Vec<u16> = st.vlans.values().filter_map(|v| v.id).collect();
    // LACP på ae-gränssnittet gäller portarna.
    let lacp: BTreeSet<u32> = d
        .ifs
        .iter()
        .filter(|i| i.lines.iter().any(|l| l.text.starts_with("lacp ")))
        .filter_map(|i| i.number("port-channel"))
        .collect();
    for i in &mut d.ifs {
        if let Some((g, _)) = i.group {
            i.group = Some((g, !lacp.contains(&g)));
        }
    }
    for i in &mut d.ifs {
        if i.lines.iter().any(|l| l.text == "all") {
            i.allowed = None;
        }
        i.lines.clear();
        if i.trunk {
            if let Some(n) = i.native
                && let Some(a) = &mut i.allowed
            {
                a.push(n);
            }
            if let Some(a) = &mut i.allowed {
                a.sort_unstable();
                a.dedup();
            }
        } else if i.switchport {
            let ids = i.allowed.take().unwrap_or_default();
            if ids.len() > 1 {
                d.notes.push((
                    i.no,
                    format!("interface {}", i.shown),
                    "en accessport har ett VLAN".into(),
                ));
            }
            // Utan medlemskap ligger porten i VLAN 1 (default).
            i.access = Some(ids.first().copied().unwrap_or(1));
            i.explicit_access = true;
        } else if i.encap.is_none() {
            i.native = None;
        }
    }
    // Trunk utan vlan members bär inget.
    for i in &mut d.ifs {
        if i.trunk && i.allowed.is_none() && all_vlans.is_empty() {
            i.allowed = Some(Vec::new());
        }
    }

    // VRRP.
    for ((port, group), v) in std::mem::take(&mut st.vrrp) {
        let Some(vip) = v.vip else {
            d.note(v.no, &v.text, "gruppen saknar virtuell adress");
            continue;
        };
        let Ok(vrid) = u8::try_from(group) else {
            d.note(v.no, &v.text, "gruppens nummer är för stort");
            continue;
        };
        d.item(
            v.no,
            &v.text,
            Set::Vrrp {
                port,
                vrid,
                priority: v.priority.unwrap_or(100),
                vip,
                preempt: v.preempt,
                advert: v.advert,
                track: v.track,
            },
        );
    }

    // Router-id: det angivna, annars lo0.
    if let Some(id) = st.router_id.or(st.lo_ip) {
        d.item(0, "", Set::RouterId(id));
    }

    // IS-IS.
    if d.items.iter().any(|i| matches!(i.set, Set::IsisIface { .. })) {
        let level = match (st.isis_levels_off.contains(&1), st.isis_levels_off.contains(&2)) {
            (true, false) => "2",
            (false, true) => "1",
            _ => "",
        };
        d.item(
            0,
            "",
            Set::Isis {
                area: st.isis_area.clone(),
                system_id: st.isis_system.clone(),
                level: level.into(),
            },
        );
    }

    // OSPF-export: bara direkt- och statiska rutter som standardrutt går inte.
    for (p, no) in &st.ospf_export {
        d.note(
            *no,
            &format!("set protocols ospf export {p}"),
            "omfördelning till OSPF stöds inte",
        );
    }

    bgp(d, &st);

    // Åtkomstfilter.
    let mut used_acls = BTreeSet::new();
    let binds = std::mem::take(&mut st.binds);
    let mut discard_note = false;
    for (port, out, name, no, text) in binds {
        let Some(terms) = st.filters.get(&name) else {
            d.note(no, &text, "filtret finns inte");
            continue;
        };
        match filter_acl(&name, terms) {
            Ok((acl, discard)) => {
                if used_acls.insert(name.clone()) {
                    d.item(no, &text, Set::Acl(acl));
                    discard_note |= discard;
                }
                d.item(
                    no,
                    &text,
                    Set::AclBind {
                        port,
                        out,
                        acl: name.clone(),
                    },
                );
            }
            Err((n, why)) => {
                if used_acls.insert(name.clone()) {
                    d.note(n, &format!("set firewall family inet filter {name}"), why);
                }
                d.note(no, &text, "filtret importerades inte, så porten har ingen lista");
            }
        }
    }
    for name in st.filters.keys() {
        if !used_acls.contains(name) {
            d.note(
                st.filters[name].first().map_or(0, |t| t.no),
                &format!("set firewall family inet filter {name}"),
                "filtret används inte på något gränssnitt",
            );
        }
    }
    if discard_note {
        d.assumed.push(format!(
            "{}: discard i ett filter blev en nekande rad; Nätlabbs listor svarar med ICMP, Junos kastar tyst.",
            d.src.name
        ));
    }

    zones(d, &mut st);
    nat(d, &mut st);

    // DHCP-servern: varje port med en pool i sitt nät.
    let ports: Vec<String> = st.dhcp_ifaces.iter().filter_map(|(i, _)| st.port(i)).collect();
    for (name, p) in &st.pools {
        let (Some(net), Some(low), Some(high)) = (p.net, p.low, p.high) else {
            d.note(
                p.no,
                &format!("set access address-assignment pool {name}"),
                "poolen saknar nät eller adressintervall",
            );
            continue;
        };
        d.item(
            p.no,
            &format!("set access address-assignment pool {name}"),
            Set::DhcpPool {
                net,
                start: low,
                end: high,
                gateway: p.router,
                dns: p.dns.clone(),
                lease_secs: p.lease,
                ports: ports.clone(),
            },
        );
    }
    for (port, no) in &st.dhcp_ifaces {
        if st.port(port).is_none() {
            d.note(
                *no,
                &format!("dhcp-local-server interface {port}"),
                "okänt gränssnitt",
            );
        } else if st.pools.is_empty() {
            d.note(
                *no,
                &format!("dhcp-local-server interface {port}"),
                "ingen pool att dela ut ur",
            );
        }
    }

    // DHCP-relä.
    for (name, (group, ifaces, no)) in &st.relay_groups {
        let server = group
            .as_ref()
            .and_then(|g| st.relay_servers.get(g))
            .and_then(|v| v.first());
        for i in ifaces {
            match (server, st.port(i)) {
                (Some(&server), Some(port)) => d.item(
                    *no,
                    &format!("set forwarding-options dhcp-relay group {name} interface {i}"),
                    Set::Relay { port, server },
                ),
                _ => d.note(
                    *no,
                    &format!("dhcp-relay group {name} interface {i}"),
                    "server eller port saknas",
                ),
            }
        }
    }

    if st.stp {
        d.item(
            0,
            "",
            Set::Stp {
                on: true,
                rstp: st.rstp,
                priority: st.stp_priority,
            },
        );
        if st.use_mstp && !st.mstp.instances.is_empty() {
            if st.mstp.region.is_empty() {
                st.mstp.region = "junos".into();
                d.assumed
                    .push("MSTP-regionen saknade namn och heter junos.".into());
            }
            d.item(0, "", Set::Mstp(st.mstp.clone()));
        }
    }
}

/// Vad en exportpolicy släpper till BGP: (anslutna, OSPF). `None` om den gör
/// något annat också.
fn export_policy(terms: &[(Vec<String>, usize)]) -> Option<(bool, bool)> {
    let mut per_term: BTreeMap<&str, (Vec<&str>, bool)> = BTreeMap::new();
    for (p, _) in terms {
        let w: Vec<&str> = p.iter().map(String::as_str).collect();
        match w.as_slice() {
            ["term", t, "from", "protocol", pr] => per_term.entry(t).or_default().0.push(pr),
            ["term", t, "then", "accept"] => per_term.entry(t).or_default().1 = true,
            _ => return None,
        }
    }
    let (mut connected, mut ospf) = (false, false);
    for (protocols, accept) in per_term.values() {
        if !accept || protocols.is_empty() {
            return None;
        }
        for p in protocols {
            match *p {
                "direct" => connected = true,
                "ospf" => ospf = true,
                _ => return None,
            }
        }
    }
    Some((connected, ospf))
}

fn bgp(d: &mut Device, st: &State) {
    let mut started = BTreeSet::new();
    for ((vrf, name), g) in &st.groups {
        let Some(&asn) = st.asn.get(vrf).or_else(|| st.asn.get("")) else {
            d.note(
                0,
                &format!("set protocols bgp group {name}"),
                "autonomous-system saknas",
            );
            continue;
        };
        if started.insert(vrf.clone()) {
            d.item(
                0,
                "",
                Set::Bgp {
                    vrf: vrf.clone(),
                    asn,
                },
            );
        }
        for (addr, (peer_as, no)) in &g.neighbors {
            let text = format!("set protocols bgp group {name} neighbor {addr}");
            let remote_as = peer_as
                .or(g.peer_as)
                .or_else(|| (g.internal == Some(true)).then_some(asn));
            match (addr.parse::<IpAddr>(), remote_as) {
                (Ok(address), Some(remote_as)) => d.item(
                    *no,
                    &text,
                    Set::BgpNeighbor {
                        vrf: g.vrf.clone(),
                        address,
                        remote_as,
                        next_hop_self: false,
                    },
                ),
                _ => d.note(*no, &text, "adress eller peer-as saknas"),
            }
        }
        for (p, no) in &g.exports {
            let text = format!("set protocols bgp group {name} export {p}");
            match st.policy_from.get(p).and_then(|t| export_policy(t)) {
                Some((connected, ospf)) => d.item(
                    *no,
                    &text,
                    Set::BgpRedistribute {
                        vrf: vrf.clone(),
                        connected,
                        ospf,
                    },
                ),
                None => d.note(*no, &text, "bara \"from protocol direct|ospf then accept\" stöds"),
            }
        }
    }
}

/// Säkerhetszonerna och policyerna blir brandväggens zoner och regler, men
/// bara om allt går att uttrycka.
fn zones(d: &mut Device, st: &mut State) {
    let mut problems = std::mem::take(&mut st.odd_policy);
    if st.zones.is_empty() {
        for (no, why) in problems {
            d.note(no, "set security", why);
        }
        return;
    }
    let mut zones: Vec<(String, Vec<String>)> = Vec::new();
    for (name, ifaces) in &st.zones {
        let mut ports = Vec::new();
        for i in ifaces {
            match st.port(i) {
                Some(p) => ports.push(p),
                None if i.starts_with("lo0") => {}
                None => problems.push((0, format!("zonen {name}: okänt gränssnitt {i}"))),
            }
        }
        ports.dedup();
        zones.push((name.clone(), ports));
    }
    let addresses = |names: &[String], problems: &mut Vec<(usize, String)>, no: usize| -> Vec<String> {
        let mut out = Vec::new();
        for n in names {
            if n == "any" || n == "any-ipv4" {
                return vec![String::new()];
            }
            match st.books.get(n).filter(|p| cidr4(p).is_some()) {
                Some(p) => out.push(p.clone()),
                None => problems.push((no, format!("adressen {n} finns inte i address-book"))),
            }
        }
        out
    };
    let mut rules = Vec::new();
    for p in &st.policies {
        let Some(action) = p.then else {
            problems.push((p.no, format!("policyn {} saknar then", p.name)));
            continue;
        };
        if let Some(a) = p.apps.iter().find(|a| a.starts_with('?')) {
            problems.push((p.no, format!("policyn {}: \"{}\" stöds inte", p.name, &a[1..])));
            continue;
        }
        if !st.zones.contains_key(&p.from) || !st.zones.contains_key(&p.to) {
            problems.push((p.no, format!("policyn {}: okänd zon", p.name)));
            continue;
        }
        let apps: Vec<(FirewallProto, u16)> = p
            .apps
            .iter()
            .filter_map(|a| {
                let x = application(a);
                if x.is_none() {
                    problems.push((p.no, format!("applikationen {a} stöds inte")));
                }
                x
            })
            .collect();
        let src = addresses(&p.source, &mut problems, p.no);
        let dst = addresses(&p.dest, &mut problems, p.no);
        if src.len() * dst.len() * apps.len() > MAX_CROSS {
            problems.push((p.no, format!("policyn {}: för många kombinationer", p.name)));
            continue;
        }
        for s in &src {
            for t in &dst {
                for (proto, port) in &apps {
                    rules.push((
                        p.no,
                        Rule {
                            in_side: Side::Zone(p.from.clone()),
                            out_side: Side::Zone(p.to.clone()),
                            source: s.clone(),
                            destination: t.clone(),
                            proto: *proto,
                            port: *port,
                            action,
                            log: p.log,
                        },
                    ));
                }
            }
        }
    }
    if !problems.is_empty() {
        for (no, why) in problems {
            d.note(no, "set security", why);
        }
        d.note(
            0,
            "set security zones",
            "brandväggen importerades inte alls: den går inte att uttrycka exakt",
        );
        return;
    }
    for (name, ports) in zones {
        for p in &ports {
            if let Some(x) = d.ifs.iter_mut().find(|x| &x.canon == p) {
                x.wanted = true;
            }
        }
        d.item(
            0,
            "set security zones",
            Set::Zone {
                name,
                ports,
                policy: if st.default_permit {
                    FirewallAction::Allow
                } else {
                    FirewallAction::Deny
                },
            },
        );
    }
    for (no, r) in rules {
        d.item(no, "set security policies", Set::Rule(r));
    }
    if st.host_inbound {
        d.assumed.push(format!(
            "{}: host-inbound-traffic tas inte med; Nätlabbs brandvägg filtrerar bara trafik genom routern.",
            d.src.name
        ));
    }
}

fn nat(d: &mut Device, st: &mut State) {
    let mut zone_of = BTreeMap::new();
    for (z, ifaces) in &st.zones {
        for i in ifaces {
            if let Some(p) = st.port(i) {
                zone_of.entry(z.clone()).or_insert_with(Vec::new).push(p);
            }
        }
    }
    let single = |z: &str| match zone_of.get(z).map(Vec::as_slice) {
        Some([p]) => Some(p.clone()),
        _ => None,
    };
    let sets: Vec<(String, String, String, String)> = st
        .nat
        .iter()
        .filter(|(k, _)| k.2.is_empty())
        .map(|(k, n)| (k.0.clone(), k.1.clone(), n.from_zone.clone(), n.to_zone.clone()))
        .collect();
    let mut sources: Sources = BTreeMap::new();
    for ((kind, rs, rule), n) in &st.nat {
        if rule.is_empty() {
            continue;
        }
        let set = sets.iter().find(|s| &s.0 == kind && &s.1 == rs);
        if let Some((no, text)) = n.bad.first() {
            d.note(*no, text, "NAT-regeln går inte att uttrycka");
            continue;
        }
        let Some((_, _, from, to)) = set else {
            d.note(n.no, &n.text, "rule-set saknar from eller to");
            continue;
        };
        if kind == "source" {
            let Some(port) = single(to) else {
                d.note(n.no, &n.text, "NAT kräver ett enda gränssnitt i målzonen");
                continue;
            };
            if !n.interface {
                d.note(n.no, &n.text, "bara source-nat interface stöds");
                continue;
            }
            let mut any = n.source.is_empty();
            let mut nets = Vec::new();
            for a in &n.source {
                match cidr4(a) {
                    Some((ip, 0)) if ip.is_unspecified() => any = true,
                    Some(x) => nets.push(x),
                    None => {
                        d.note(n.no, &n.text, "okänd källadress");
                    }
                }
            }
            let e = sources
                .entry(port)
                .or_insert_with(|| (n.no, n.text.clone(), Vec::new(), false));
            e.2.extend(nets);
            e.3 |= any;
            d.assumed.push(format!(
                "{}: NAT från zonen {from} gäller all trafik ut genom WAN i Nätlabb.",
                d.src.name
            ));
        } else {
            let pool = n.pool.as_ref().and_then(|p| st.nat_pools.get(p));
            let proto = match n.protocol.as_deref() {
                None | Some("tcp") => ForwardProto::Tcp,
                Some("udp") => ForwardProto::Udp,
                Some(_) => {
                    d.note(n.no, &n.text, "bara tcp eller udp");
                    continue;
                }
            };
            let Some((Some(to_addr), to_port)) = pool.copied() else {
                d.note(n.no, &n.text, "poolen saknar adress");
                continue;
            };
            let (Some(ext), Some(dest)) = (n.dest_port, n.dest.as_deref()) else {
                d.note(n.no, &n.text, "destination-address och destination-port krävs");
                continue;
            };
            // Porten är den vars adress regeln matchar.
            let dest = dest.strip_suffix("/32").unwrap_or(dest);
            let port = ip4(dest).and_then(|a| {
                d.ifs
                    .iter()
                    .find(|i| i.ips.iter().any(|x| x.0 == a))
                    .map(|i| i.canon.clone())
            });
            let Some(port) = port else {
                d.note(n.no, &n.text, "måladressen är inte routerns");
                continue;
            };
            if n.protocol.is_none() {
                d.assumed
                    .push(format!("{}: destination-NAT utan protocol blev TCP.", d.src.name));
            }
            d.item(
                n.no,
                &n.text,
                Set::Forward {
                    port,
                    proto,
                    external: ext,
                    to: to_addr.to_string(),
                    internal: to_port.unwrap_or(ext),
                },
            );
        }
    }
    d.assumed.dedup();
    for (port, (no, text, nets, any)) in sources {
        d.item(
            no,
            &text,
            Set::NatOut {
                port,
                sources: if any { Vec::new() } else { nets },
            },
        );
    }
}
