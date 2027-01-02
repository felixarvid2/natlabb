//! Import och export av containerlab-filer (`.clab.yml`).
//!
//! Export: datorer, routrar och containrar blir noder av slaget `linux` med
//! `exec`-rader för adresser, VLAN och rutter, och switchar blir `bridge` eller
//! `ovs-bridge`. Lösenord och tjänster följer aldrig med.
//!
//! Import: filen är opålitlig. Den läses med gränser för storlek, djup och
//! antal (utan ankare och alias), namnen kontrolleras, inga sökvägar följs och
//! inga `exec`-rader körs. De former av `ip` som förstås blir fält i
//! ritningen; allt annat listas som "följde inte med".

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::{Yaml, YamlLoader};

use crate::model::{Iface, LinkId, MAX_IFNAME, Node, NodeId, NodeKind, Route, SubIface, Topology, VlanMode};
use crate::{container, layout, validate};

/// Större filer läses inte.
pub const MAX_BYTES: usize = 1 << 20;
const MAX_NODES: usize = 200;
const MAX_LINKS: usize = 500;
const MAX_EXEC: usize = 200;
const MAX_DEPTH: usize = 20;
const MAX_EVENTS: usize = 50_000;

/// Avbilden för datorer och routrar: den har `ip`, `ping` och `tcpdump`.
pub const IMAGE: &str = "ghcr.io/hellt/network-multitool:latest";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Export {
    pub text: String,
    /// Det som inte följde med.
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Import {
    pub topo: Topology,
    pub skipped: Vec<String>,
}

fn quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

fn ifname_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_IFNAME
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// `adress/prefix` med giltig längd.
pub(crate) fn cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (len <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, len))
}

// ------------------------------------------------------------------ export

/// `ethN` eller `ethN.V` flyttas till `ethN+1`: containerlab har `eth0` till
/// hanteringsnätet.
fn shift_name(name: &str, by: i64) -> String {
    let Some(rest) = name.strip_prefix("eth") else {
        return name.to_string();
    };
    let (num, tail) = rest.split_at(rest.find('.').unwrap_or(rest.len()));
    match num.parse::<i64>() {
        Ok(n) if n + by >= 0 => format!("eth{}{tail}", n + by),
        _ => name.to_string(),
    }
}

fn vlan_label(i: &Iface) -> Option<String> {
    let v = match &i.vlan {
        VlanMode::None => return None,
        VlanMode::Access(v) => format!("access {v}"),
        VlanMode::Trunk(v) => {
            let list: Vec<String> = v.iter().map(u16::to_string).collect();
            format!("trunk {}", list.join(","))
        }
    };
    Some(match i.native_vlan {
        Some(n) => format!("{v} native {n}"),
        None => v,
    })
}

/// Raderna `bridge vlan` (eller `ovs-vsctl`) som ger en port samma VLAN.
fn vlan_commands(kind: NodeKind, i: &Iface) -> Vec<String> {
    let p = &i.name;
    let list = |v: &[u16]| v.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
    match (&i.vlan, kind) {
        (VlanMode::None, _) => Vec::new(),
        (VlanMode::Access(v), NodeKind::OvsSwitch) => vec![format!("ovs-vsctl set port {p} tag={v}")],
        (VlanMode::Trunk(v), NodeKind::OvsSwitch) => {
            vec![format!("ovs-vsctl set port {p} trunks={}", list(v))]
        }
        (VlanMode::Access(v), _) => vec![
            format!("bridge vlan del dev {p} vid 1"),
            format!("bridge vlan add dev {p} vid {v} pvid untagged"),
        ],
        (VlanMode::Trunk(v), _) => {
            let mut out: Vec<String> = v
                .iter()
                .map(|v| {
                    if Some(*v) == i.native_vlan {
                        format!("bridge vlan add dev {p} vid {v} pvid untagged")
                    } else {
                        format!("bridge vlan add dev {p} vid {v}")
                    }
                })
                .collect();
            out.insert(0, format!("bridge vlan del dev {p} vid 1"));
            out
        }
    }
}

/// Det hos en enhet som inte går att uttrycka i containerlab.
fn left_behind(t: &Topology, n: &Node) -> Vec<&'static str> {
    let ns = &n.ns;
    let ifaces = || {
        t.links_of(n.id)
            .filter_map(|l| l.ends_for(n.id))
            .map(|(e, _)| &e.iface)
    };
    [
        ("tjänster", !ns.services.is_empty()),
        ("dynamisk routing", ns.routing.uses_frr()),
        ("SRv6", ns.routing.srv6.is_some()),
        ("VRRP", !ns.vrrp.is_empty()),
        ("EIGRP", ns.eigrp.is_some()),
        ("HSRP", !ns.hsrp.is_empty()),
        ("PPPoE", ns.pppoe.is_some() || ns.pppoe_server.is_some()),
        (
            "prefixdelegering",
            ns.pd_server.is_some() || ns.pd_client.is_some(),
        ),
        ("trådlös accesspunkt", ns.ap.is_some()),
        ("GRE-tunnlar", !ns.gre.is_empty()),
        ("DMVPN", ns.dmvpn.is_some()),
        ("IP-telefon (baresip) och röst-VLAN", ns.phone.is_some()),
        ("IoT-enheter (MQTT)", ns.iot.is_some()),
        (
            "styrenheter, operatörspaneler och Modbusfilter",
            ns.plc.is_some() || ns.hmi.is_some() || ns.modbus_filter.is_some(),
        ),
        ("gästportal", !ns.portals.is_empty()),
        (
            "internetlänkar och regler",
            ns.wan.is_some() || !ns.policy.is_empty() || !ns.ip_policy.is_empty(),
        ),
        (
            "brandvägg och NAT",
            !ns.nft.trim().is_empty()
                || !ns.nat_iface.is_empty()
                || !ns.firewall_rules.is_empty()
                || !ns.firewall_zones.is_empty(),
        ),
        (
            "access-listor",
            !ns.acls.is_empty()
                || !ns.acl_bind.is_empty()
                || !ns.acls6.is_empty()
                || !ns.acl6_bind.is_empty()
                || !ns.nat_list.is_empty(),
        ),
        ("DHCP", !ns.dhcp_servers.is_empty() || ns.dhcp_relay.is_some()),
        ("router advertisements", !ns.ra.is_empty()),
        ("namnservrar", !ns.nameservers.is_empty()),
        (
            "krypterad DNS",
            !ns.dns_via.is_plain()
                || ns.dns_policy.is_some()
                || ns.services.iter().any(|s| s.dns_tls.is_some()),
        ),
        (
            "tidsservrar och loggserver",
            !ns.ntp_servers.is_empty() || !ns.syslog_server.is_empty(),
        ),
        (
            "DHCP-klient eller SLAAC på gränssnitten",
            ifaces().any(|i| i.dhcp || !i.auto6.is_off()),
        ),
        (
            "802.1X och port security",
            ifaces().any(|i| i.dot1x || i.eap.is_some() || i.port_security.is_some()),
        ),
        ("fast MAC-adress", ifaces().any(|i| !i.mac.is_empty())),
        (
            "spanning tree och VXLAN i switchen",
            n.switch.stp || n.switch.rstp || !n.switch.vxlans.is_empty(),
        ),
        ("containerns kommando", !n.container.command.is_empty()),
        ("Mätvärden", n.metrics.is_some()),
        ("Grafanas datakälla och paneler", n.container.grafana),
    ]
    .into_iter()
    .filter_map(|(what, has)| has.then_some(what))
    .collect()
}

fn exec_lines(t: &Topology, n: &Node, rename: &dyn Fn(&str) -> String) -> Vec<String> {
    let mut x = Vec::new();
    let mut v6 = false;
    for l in t.links_of(n.id) {
        let Some((e, _)) = l.ends_for(n.id) else { continue };
        let i = &e.iface;
        if !ifname_ok(&i.name) {
            continue;
        }
        let dev = rename(&i.name);
        if let Some(mtu) = i.mtu {
            x.push(format!("ip link set {dev} mtu {mtu}"));
        }
        for a in i.addrs.iter().filter(|_| !i.dhcp) {
            if let Some((ip, len)) = cidr(a) {
                v6 |= ip.is_ipv6();
                x.push(format!("ip addr add {ip}/{len} dev {dev}"));
            }
        }
        x.push(format!("ip link set {dev} {}", if i.up { "up" } else { "down" }));
        for s in &i.vlans {
            let sub = format!("{dev}.{}", s.vid);
            x.push(format!(
                "ip link add link {dev} name {sub} type vlan id {}",
                s.vid
            ));
            for a in &s.addrs {
                if let Some((ip, len)) = cidr(a) {
                    v6 |= ip.is_ipv6();
                    x.push(format!("ip addr add {ip}/{len} dev {sub}"));
                }
            }
            if let Some(mtu) = s.mtu {
                x.push(format!("ip link set {sub} mtu {mtu}"));
            }
            x.push(format!("ip link set {sub} up"));
        }
    }
    if n.ns.forwarding {
        x.push("sysctl -w net.ipv4.ip_forward=1".into());
        if v6 {
            x.push("sysctl -w net.ipv6.conf.all.forwarding=1".into());
        }
    }
    // Containern har redan en standardrutt via hanteringsnätet: ersätt den.
    for (g, flag) in [(&n.ns.gateway, ""), (&n.ns.gateway6, "-6 ")] {
        if let Ok(g) = g.trim().parse::<IpAddr>() {
            x.push(format!("ip {flag}route replace default via {g}"));
        }
    }
    for r in &n.ns.routes {
        let dest = r.dest.trim();
        if dest != "default" && cidr(dest).is_none() && dest.parse::<IpAddr>().is_err() {
            continue;
        }
        let mut s = format!(
            "ip {}route replace {dest}",
            if dest.contains(':') || r.via.contains(':') {
                "-6 "
            } else {
                ""
            }
        );
        if let Ok(via) = r.via.trim().parse::<IpAddr>() {
            s.push_str(&format!(" via {via}"));
        }
        if ifname_ok(r.dev.trim()) {
            s.push_str(&format!(" dev {}", rename(r.dev.trim())));
        }
        x.push(s);
    }
    x
}

/// Ritningen som en containerlab-fil.
pub fn export(t: &Topology) -> Export {
    let mut skipped = Vec::new();
    if !t.traffic.is_empty() {
        skipped.push("trafikgeneratorns strömmar (körs bara i Nätlabb)".into());
    }
    for n in t.nodes.iter().filter(|n| crate::ssh::wanted(&n.ssh)) {
        skipped.push(format!(
            "{}: SSH, NETCONF, RESTCONF och gNMI (körs bara i Nätlabb)",
            n.name
        ));
    }
    for n in t.nodes.iter().filter(|n| n.flow_export.is_some()) {
        skipped.push(format!("{}: flödesexporten (körs bara i Nätlabb)", n.name));
    }
    for n in t
        .nodes
        .iter()
        .filter(|n| n.ns.services.iter().any(crate::siem::is_siem))
    {
        skipped.push(format!("{}: SIEM:et (körs bara i Nätlabb)", n.name));
    }
    if t.sdwan.is_some() {
        skipped.push("SD-WAN (tunnlarna och agenten körs bara i Nätlabb)".into());
    }
    // containerlab-filen sätter inte upp VRF: det tas bort och sägs.
    let mut t = t.clone();
    let ids: Vec<_> = t.nodes.iter().map(|n| (n.id, n.name.clone())).collect();
    for (id, name) in ids {
        if crate::vrf::strip(&mut t, id) {
            skipped.push(format!(
                "{name}: VRF (gränssnitten i VRF:er får ingen adress, VRF-rutter och routing per VRF följde inte med)"
            ));
        }
    }
    let t = &t;
    let mut lab: String = t
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(30)
        .collect();
    if lab.trim_matches('-').is_empty() {
        lab = "natlabb".into();
    }
    let mut nodes = String::new();
    let mut comments = Vec::new();
    let mut names: BTreeMap<NodeId, String> = BTreeMap::new();
    let mut shifted: BTreeSet<NodeId> = BTreeSet::new();
    for n in &t.nodes {
        let kind = match n.kind {
            NodeKind::Container if n.container.k8s.is_some() => {
                skipped.push(format!("{}: Kubernetes-noder finns inte i containerlab", n.name));
                continue;
            }
            NodeKind::Pc | NodeKind::Router => "linux",
            NodeKind::Container if !n.container.existing && container::valid_image(&n.container.image) => {
                "linux"
            }
            NodeKind::Switch => "bridge",
            NodeKind::OvsSwitch => "ovs-bridge",
            _ => {
                skipped.push(format!(
                    "{}: {} finns inte i containerlab",
                    n.name,
                    n.kind.label()
                ));
                continue;
            }
        };
        if !node_name_ok(&n.name) {
            skipped.push(format!("{}: namnet går inte att använda i containerlab", n.name));
            continue;
        }
        names.insert(n.id, n.name.clone());
        for what in left_behind(t, n) {
            skipped.push(format!("{}: {what}", n.name));
        }
        nodes.push_str(&format!("    {}:\n      kind: {kind}\n", quote(&n.name)));
        let mut labels = vec![
            ("graph-posX".to_string(), format!("{}", n.pos[0].round())),
            ("graph-posY".to_string(), format!("{}", n.pos[1].round())),
        ];
        if kind == "linux" {
            let image = if n.kind == NodeKind::Container {
                n.container.image.as_str()
            } else {
                IMAGE
            };
            nodes.push_str(&format!("      image: {}\n", quote(image)));
            let tag = match n.kind {
                NodeKind::Router => "router",
                NodeKind::Container => "container",
                _ => "pc",
            };
            labels.push(("natlabb-kind".into(), tag.into()));
            if t.links_of(n.id)
                .any(|l| l.ends_for(n.id).is_some_and(|(e, _)| e.iface.name == "eth0"))
            {
                shifted.insert(n.id);
                labels.push(("natlabb-eth-shift".into(), "1".into()));
            }
        } else {
            for l in t.links_of(n.id) {
                let Some((e, _)) = l.ends_for(n.id) else { continue };
                if let Some(v) = vlan_label(&e.iface)
                    && ifname_ok(&e.iface.name)
                {
                    labels.push((format!("natlabb-vlan.{}", e.iface.name), v));
                    comments.extend(vlan_commands(n.kind, &e.iface));
                }
            }
        }
        nodes.push_str("      labels:\n");
        for (k, v) in labels {
            nodes.push_str(&format!("        {}: {}\n", quote(&k), quote(&v)));
        }
        if kind == "linux" {
            let by = i64::from(shifted.contains(&n.id));
            let lines = exec_lines(t, n, &|d| shift_name(d, by));
            if !lines.is_empty() {
                nodes.push_str("      exec:\n");
                for l in lines {
                    nodes.push_str(&format!("        - {}\n", quote(&l)));
                }
            }
        }
    }
    let mut links = String::new();
    for l in &t.links {
        if l.is_radio() {
            let name = |id| t.node(id).map(|n| n.name.clone()).unwrap_or_default();
            skipped.push(format!(
                "den trådlösa länken mellan {} och {}",
                name(l.a.node),
                name(l.b.node)
            ));
            continue;
        }
        let ends = [&l.a, &l.b].map(|e| {
            let name = names.get(&e.node)?;
            let by = i64::from(shifted.contains(&e.node));
            ifname_ok(&e.iface.name).then(|| quote(&format!("{name}:{}", shift_name(&e.iface.name, by))))
        });
        let [Some(a), Some(b)] = ends else {
            let name = |id| t.node(id).map(|n| n.name.clone()).unwrap_or_default();
            skipped.push(format!(
                "kabeln mellan {} och {} (en ände följde inte med)",
                name(l.a.node),
                name(l.b.node)
            ));
            continue;
        };
        links.push_str(&format!("    - endpoints: [{a}, {b}]\n"));
        if l.netem.is_some() || l.bond.is_some() || l.mlag.is_some() {
            skipped.push(format!("kabelegenskaper och bond på {a} till {b}"));
        }
        if l.macsec.is_some() {
            skipped.push(format!("MACsec på {a} till {b}"));
        }
    }
    let mut text = String::from("# Skapad av Nätlabb. Kör: sudo containerlab deploy -t DENNA-FIL\n");
    if !comments.is_empty() {
        text.push_str("# Bryggorna (kind bridge/ovs-bridge) måste finnas på värden. Portarnas VLAN:\n");
        for c in &comments {
            text.push_str(&format!("#   {c}\n"));
        }
        skipped.push("switchportarnas VLAN ställs in på värden (kommandona står överst i filen)".into());
    } else if t.nodes.iter().any(|n| n.kind.is_switch()) {
        text.push_str("# Bryggorna (kind bridge/ovs-bridge) måste finnas på värden innan deploy.\n");
    }
    text.push_str(&format!("name: {lab}\ntopology:\n  nodes:\n"));
    text.push_str(if nodes.is_empty() { "    {}\n" } else { &nodes });
    if !links.is_empty() {
        text.push_str("  links:\n");
        text.push_str(&links);
    }
    Export { text, skipped }
}

// ------------------------------------------------------------------ import

fn node_name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && n != "."
        && n != ".."
        && !n.starts_with('-')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Text ur filen som får visas: utan styrtecken och inte för lång.
fn shown(s: &str) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).take(80).collect();
    if s.chars().count() > 80 {
        out.push('…');
    }
    out
}

/// Nekar ankare, alias, för djupa och för stora filer innan något byggs upp.
pub(crate) fn guard(text: &str) -> Result<()> {
    if text.len() > MAX_BYTES {
        bail!("Filen är för stor (högst {} kB).", MAX_BYTES / 1024);
    }
    let mut p = Parser::new_from_str(text);
    let (mut depth, mut events) = (0usize, 0usize);
    loop {
        let (e, _) = p.next_token().context("Filen är inte giltig YAML")?;
        events += 1;
        match e {
            Event::Alias(_) => bail!("Ankare och alias (&, *) stöds inte."),
            Event::SequenceStart(..) | Event::MappingStart(..) => depth += 1,
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            Event::StreamEnd => return Ok(()),
            _ => {}
        }
        if depth > MAX_DEPTH || events > MAX_EVENTS {
            bail!("Filen är för stor eller för djupt nästlad.");
        }
    }
}

fn scalar(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) | Yaml::Real(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn entries(y: &Yaml) -> Vec<(String, &Yaml)> {
    y.as_hash()
        .map(|h| h.iter().filter_map(|(k, v)| Some((scalar(k)?, v))).collect())
        .unwrap_or_default()
}

/// En nod som den står i filen, med `defaults`, `kinds` och `groups` inräknade.
#[derive(Default)]
struct Raw {
    kind: String,
    image: String,
    exec: Vec<String>,
    env: BTreeSet<String>,
    labels: BTreeMap<String, String>,
    other: BTreeSet<String>,
}

impl Raw {
    fn merge(&mut self, y: &Yaml) {
        for (k, v) in entries(y) {
            match k.as_str() {
                "kind" => self.kind = scalar(v).unwrap_or_default(),
                "image" => self.image = scalar(v).unwrap_or_default(),
                "group" => {}
                "exec" => self
                    .exec
                    .extend(v.as_vec().into_iter().flatten().filter_map(scalar)),
                "env" => self.env.extend(entries(v).into_iter().map(|(k, _)| k)),
                "labels" => self
                    .labels
                    .extend(entries(v).into_iter().filter_map(|(k, v)| Some((k, scalar(v)?)))),
                // Hanteringsnätets adresser hör inte till labbet.
                k if k.starts_with("mgmt") => {}
                _ => {
                    self.other.insert(k);
                }
            }
        }
    }
}

/// Det en `exec`-rad gör, när den förstås.
enum Op {
    Addr(String, String),
    Route { dest: String, via: String, dev: String },
    Up(String, bool),
    Mtu(String, u32),
    Vlan { parent: String, name: String, vid: u16 },
    Forward,
}

/// Bara de former av `ip` (och sysctl för vidarebefordran) som exporten skriver.
/// Raden tolkas som text och körs aldrig.
fn parse_exec(line: &str) -> Option<Op> {
    if line.len() > 200
        || line.chars().any(|c| {
            c.is_control() || matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '(' | ')' | '\\')
        })
    {
        return None;
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    if let [
        "sysctl",
        "-w",
        "net.ipv4.ip_forward=1" | "net.ipv6.conf.all.forwarding=1",
    ] = words.as_slice()
    {
        return Some(Op::Forward);
    }
    let rest = words.strip_prefix(&["ip"])?;
    let rest = match rest {
        ["-4" | "-6", r @ ..] => r,
        r => r,
    };
    let (object, rest) = rest.split_first()?;
    let dev = |d: &str| ifname_ok(d).then(|| d.to_string());
    match (*object, rest) {
        ("addr" | "address" | "a", ["add" | "replace", a, "dev", d]) => {
            cidr(a)?;
            Some(Op::Addr(dev(d)?, a.to_string()))
        }
        ("route" | "r", ["add" | "replace", dest, tail @ ..]) => {
            let dest = *dest;
            if dest != "default" && cidr(dest).is_none() && dest.parse::<IpAddr>().is_err() {
                return None;
            }
            let ip = |v: &str| v.parse::<IpAddr>().ok().map(|_| v.to_string());
            let (via, d) = match tail {
                ["via", v] => (ip(v)?, String::new()),
                ["via", v, "dev", d] => (ip(v)?, dev(d)?),
                ["dev", d] => (String::new(), dev(d)?),
                _ => return None,
            };
            Some(Op::Route {
                dest: dest.to_string(),
                via,
                dev: d,
            })
        }
        ("link" | "l", ["add", "link", parent, "name", name, "type", "vlan", "id", vid]) => {
            let vid: u16 = vid.parse().ok().filter(|v| (1..=4094).contains(v))?;
            Some(Op::Vlan {
                parent: dev(parent)?,
                name: dev(name)?,
                vid,
            })
        }
        ("link" | "l", ["set", tail @ ..]) => {
            let tail = tail.strip_prefix(&["dev"]).unwrap_or(tail);
            match tail {
                [d, "up"] => Some(Op::Up(dev(d)?, true)),
                [d, "down"] => Some(Op::Up(dev(d)?, false)),
                [d, "mtu", m] => Some(Op::Mtu(
                    dev(d)?,
                    m.parse().ok().filter(|m| (68..=65535).contains(m))?,
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

fn parse_vlan(s: &str) -> Option<(VlanMode, Option<u16>)> {
    let vid = |v: &str| v.parse::<u16>().ok().filter(|v| (1..=4094).contains(v));
    let words: Vec<&str> = s.split_whitespace().collect();
    let (base, native) = match words.as_slice() {
        [a, b] => ((*a, *b), None),
        [a, b, "native", n] => ((*a, *b), Some(vid(n)?)),
        _ => return None,
    };
    match base {
        ("access", v) => Some((VlanMode::Access(vid(v)?), native)),
        ("trunk", v) => Some((
            VlanMode::Trunk(v.split(',').map(vid).collect::<Option<_>>()?),
            native,
        )),
        _ => None,
    }
}

/// `(nod, gränssnitt)` för båda ändarna, ur kort eller utökad form.
fn link_ends(y: &Yaml) -> Option<[(String, String); 2]> {
    let ends = y["endpoints"].as_vec()?;
    let [a, b] = ends.as_slice() else {
        return None;
    };
    let end = |y: &Yaml| match y {
        Yaml::String(s) => s.split_once(':').map(|(n, i)| (n.to_string(), i.to_string())),
        _ => Some((scalar(&y["node"])?, scalar(&y["interface"])?)),
    };
    Some([end(a)?, end(b)?])
}

/// Läser filen på `path`, om den är en vanlig fil som inte är för stor.
pub fn load(path: &std::path::Path) -> Result<Import> {
    use std::io::Read;
    let f = std::fs::File::open(path).with_context(|| format!("kunde inte öppna {}", path.display()))?;
    if !f.metadata()?.is_file() {
        bail!("{} är inte en vanlig fil.", path.display());
    }
    let mut text = String::new();
    f.take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .context("Filen är inte text")?;
    import(&text)
}

/// Läser en containerlab-fil.
pub fn import(text: &str) -> Result<Import> {
    guard(text)?;
    let docs = YamlLoader::load_from_str(text).context("Filen är inte giltig YAML")?;
    let [doc] = docs.as_slice() else {
        bail!("Filen ska innehålla ett YAML-dokument.");
    };
    let topology = &doc["topology"];
    let nodes = entries(&topology["nodes"]);
    if nodes.is_empty() {
        bail!("Det här är ingen containerlab-fil: topology.nodes saknas.");
    }
    let links: &[Yaml] = topology["links"].as_vec().map_or(&[], Vec::as_slice);
    if nodes.len() > MAX_NODES || links.len() > MAX_LINKS {
        bail!("För många noder eller kablar (högst {MAX_NODES} och {MAX_LINKS}).");
    }
    let mut out = Import::default();
    let skip = &mut out.skipped;
    let t = &mut out.topo;
    t.name = scalar(&doc["name"]).map(|n| shown(&n)).unwrap_or_default();
    for (k, _) in entries(doc) {
        match k.as_str() {
            "name" | "topology" => {}
            "mgmt" => skip.push("mgmt (hanteringsnätet) används inte".into()),
            k => skip.push(format!("fältet {} överst i filen", shown(k))),
        }
    }

    // Namn i filen -> (enhet, rå beskrivning).
    let mut made: BTreeMap<String, (NodeId, Raw)> = BTreeMap::new();
    let mut unplaced = Vec::new();
    for (name, y) in nodes {
        let mut raw = Raw::default();
        raw.merge(&topology["defaults"]);
        let mut own = Raw::default();
        own.merge(y);
        let kind = if own.kind.is_empty() {
            raw.kind.clone()
        } else {
            own.kind.clone()
        };
        raw.merge(&topology["kinds"][kind.as_str()]);
        if let Some(g) = scalar(&y["group"]) {
            raw.merge(&topology["groups"][g.as_str()]);
        }
        raw.merge(y);
        raw.kind = if raw.kind.is_empty() { kind } else { raw.kind };
        let label = raw.labels.get("natlabb-kind").map(String::as_str);
        let forwards = raw
            .exec
            .iter()
            .any(|l| matches!(parse_exec(l), Some(Op::Forward)));
        let kind = match raw.kind.as_str() {
            "linux" => match label {
                Some("container") if container::valid_image(&raw.image) => NodeKind::Container,
                Some("router") => NodeKind::Router,
                Some(_) => NodeKind::Pc,
                None if forwards || raw.image.contains("frr") => NodeKind::Router,
                None => NodeKind::Pc,
            },
            "bridge" => NodeKind::Switch,
            "ovs-bridge" => NodeKind::OvsSwitch,
            other => {
                skip.push(format!(
                    "noden {}: slaget {} stöds inte",
                    shown(&name),
                    shown(if other.is_empty() { "(inget)" } else { other })
                ));
                continue;
            }
        };
        let pos = |k: &str| raw.labels.get(k).and_then(|v| v.parse::<f32>().ok());
        let pos = match (pos("graph-posX"), pos("graph-posY")) {
            (Some(x), Some(y)) if x.abs() < 1e5 && y.abs() < 1e5 => Some([x, y]),
            _ => None,
        };
        let id = t.add_node(kind, pos.unwrap_or([0.0, 0.0]));
        if pos.is_none() {
            unplaced.push(id);
        }
        let ok = node_name_ok(&name)
            && (!kind.is_switch() || name.len() <= MAX_IFNAME)
            && !t.nodes.iter().any(|n| n.id != id && n.name == name);
        if let Some(n) = t.node_mut(id) {
            if ok {
                n.name = name.clone();
            } else {
                skip.push(format!(
                    "namnet {} går inte att använda: enheten heter {}",
                    shown(&name),
                    n.name
                ));
            }
            if kind == NodeKind::Container {
                n.container.image = raw.image.clone();
                skip.push(format!(
                    "OBS {}: när nätet byggs körs avbilden {}",
                    n.name,
                    shown(&raw.image)
                ));
            } else {
                if kind == NodeKind::Router {
                    n.ns.forwarding = forwards;
                }
                if raw.kind == "linux" && !raw.image.is_empty() && raw.image != IMAGE {
                    skip.push(format!("{}: avbilden {}", n.name, shown(&raw.image)));
                }
            }
            if !raw.env.is_empty() {
                let names: Vec<String> = raw.env.iter().map(|e| shown(e)).collect();
                skip.push(format!("{}: miljövariablerna {}", n.name, names.join(", ")));
            }
            for k in &raw.other {
                skip.push(format!("{}: fältet {}", n.name, shown(k)));
            }
        }
        made.insert(name, (id, raw));
    }

    let mut used: BTreeSet<(Option<NodeId>, String)> = BTreeSet::new();
    let mut ends_of: BTreeMap<(NodeId, String), LinkId> = BTreeMap::new();
    for (nr, y) in links.iter().enumerate() {
        let nr = nr + 1;
        let kind = scalar(&y["type"]).unwrap_or_default();
        let ends = matches!(kind.as_str(), "" | "veth")
            .then(|| link_ends(y))
            .flatten();
        let Some([a, b]) = ends else {
            skip.push(format!("kabel nr {nr}: bara veth mellan två noder stöds"));
            continue;
        };
        let (Some((ia, _)), Some((ib, _))) = (made.get(&a.0), made.get(&b.0)) else {
            skip.push(format!(
                "kabel nr {nr} ({}:{} till {}:{}): en ände finns inte i ritningen",
                shown(&a.0),
                shown(&a.1),
                shown(&b.0),
                shown(&b.1)
            ));
            continue;
        };
        let (ia, ib) = (*ia, *ib);
        // Switchportar ligger på värden och får heta olika alla.
        let space = |id: NodeId| t.node(id).filter(|n| !n.kind.is_switch()).map(|_| id);
        let (ka, kb) = ((space(ia), a.1.clone()), (space(ib), b.1.clone()));
        if ia == ib
            || !ifname_ok(&a.1)
            || !ifname_ok(&b.1)
            || ka == kb
            || used.contains(&ka)
            || used.contains(&kb)
        {
            skip.push(format!(
                "kabel nr {nr}: gränssnittsnamnen {} och {} går inte att använda",
                shown(&a.1),
                shown(&b.1)
            ));
            continue;
        }
        used.insert(ka);
        used.insert(kb);
        let id = t.add_link(ia, ib);
        let mtu = scalar(&y["mtu"]).and_then(|m| m.parse().ok());
        if let Some(l) = t.link_mut(id) {
            l.a.iface.name = a.1.clone();
            l.b.iface.name = b.1.clone();
            for i in [&mut l.a.iface, &mut l.b.iface] {
                i.mtu = mtu.filter(|m| (68..=65535).contains(m));
            }
        }
        ends_of.insert((ia, a.1), id);
        ends_of.insert((ib, b.1), id);
    }

    for (id, raw) in made.values() {
        apply_node(t, *id, raw, &ends_of, skip)?;
    }

    if !unplaced.is_empty() {
        let pos = layout::auto_layout(t, &layout::LayoutOpts::default());
        for id in unplaced {
            if let (Some(p), Some(n)) = (pos.get(&id), t.node_mut(id)) {
                n.pos = *p;
            }
        }
    }
    for p in validate::validate(t) {
        if p.severity == validate::Severity::Error {
            skip.push(format!("kontroll: {}", p.message));
        }
    }
    Ok(out)
}

fn iface_of<'a>(
    t: &'a mut Topology,
    ends: &BTreeMap<(NodeId, String), LinkId>,
    node: NodeId,
    name: &str,
) -> Option<&'a mut Iface> {
    let l = t.link_mut(*ends.get(&(node, name.to_string()))?)?;
    Some(if l.a.node == node && l.a.iface.name == name {
        &mut l.a.iface
    } else {
        &mut l.b.iface
    })
}

/// `exec`-raderna och portarnas VLAN för en nod.
fn apply_node(
    t: &mut Topology,
    id: NodeId,
    raw: &Raw,
    ends: &BTreeMap<(NodeId, String), LinkId>,
    skip: &mut Vec<String>,
) -> Result<()> {
    let Some(node) = t.node(id) else { return Ok(()) };
    let (name, kind) = (node.name.clone(), node.kind);
    if raw.exec.len() > MAX_EXEC {
        bail!("{name}: för många exec-rader (högst {MAX_EXEC}).");
    }
    if kind.is_switch() {
        for (k, v) in &raw.labels {
            if let Some(port) = k.strip_prefix("natlabb-vlan.") {
                match (parse_vlan(v), iface_of(t, ends, id, port)) {
                    (Some((mode, native)), Some(i)) => {
                        i.vlan = mode;
                        i.native_vlan = native;
                    }
                    _ => skip.push(format!("{name}: VLAN för porten {}", shown(port))),
                }
            }
        }
        for l in &raw.exec {
            skip.push(format!("{name}: exec \"{}\" (på en switch)", shown(l)));
        }
        return Ok(());
    }
    let shift = i64::from(raw.labels.contains_key("natlabb-eth-shift"));
    // Undergränssnitt som filen skapar: namn -> (förälder, VLAN-id).
    let mut subs: BTreeMap<String, (String, u16)> = BTreeMap::new();
    for line in &raw.exec {
        let missing = |d: &str| format!("{name}: {} finns inte (ingen kabel): \"{}\"", d, shown(line));
        let Some(op) = parse_exec(line) else {
            skip.push(format!("{name}: exec \"{}\"", shown(line)));
            continue;
        };
        match op {
            Op::Forward => {
                if let Some(n) = t.node_mut(id) {
                    n.ns.forwarding = true;
                }
            }
            Op::Vlan {
                parent,
                name: sub,
                vid,
            } => match iface_of(t, ends, id, &parent) {
                Some(i) => {
                    i.vlans.push(SubIface {
                        down: false,
                        vid,
                        addrs: Vec::new(),
                        mtu: None,
                        vrf: String::new(),
                    });
                    subs.insert(sub, (parent, vid));
                }
                None => skip.push(missing(&parent)),
            },
            Op::Addr(dev, addr) => {
                if addr.contains(':')
                    && let Some(n) = t.node_mut(id)
                {
                    n.ns.disable_ipv6 = false;
                }
                if let Some((parent, vid)) = subs.get(&dev).cloned() {
                    if let Some(s) =
                        iface_of(t, ends, id, &parent).and_then(|i| i.vlans.iter_mut().find(|s| s.vid == vid))
                    {
                        s.addrs.push(addr);
                    }
                } else if let Some(i) = iface_of(t, ends, id, &dev) {
                    i.addrs.push(addr);
                } else {
                    skip.push(missing(&dev));
                }
            }
            // Undergränssnitt är alltid påslagna.
            Op::Up(dev, up) => match iface_of(t, ends, id, &dev) {
                Some(i) => i.up = up,
                None if subs.contains_key(&dev) || dev == "lo" => {}
                None => skip.push(missing(&dev)),
            },
            Op::Mtu(dev, mtu) => {
                if let Some((parent, vid)) = subs.get(&dev).cloned() {
                    if let Some(s) =
                        iface_of(t, ends, id, &parent).and_then(|i| i.vlans.iter_mut().find(|s| s.vid == vid))
                    {
                        s.mtu = Some(mtu);
                    }
                } else if let Some(i) = iface_of(t, ends, id, &dev) {
                    i.mtu = Some(mtu);
                } else {
                    skip.push(missing(&dev));
                }
            }
            Op::Route { dest, via, dev } => {
                let dev = shift_name(&dev, -shift);
                let Some(n) = t.node_mut(id) else { continue };
                if dest == "default" && dev.is_empty() {
                    if via.contains(':') {
                        n.ns.gateway6 = via;
                    } else {
                        n.ns.gateway = via;
                    }
                } else {
                    n.ns.routes.push(Route {
                        dest,
                        via,
                        dev,
                        vrf: String::new(),
                    });
                }
            }
        }
    }
    // Sist: tillbaka till Nätlabbs gränssnittsnamn.
    if shift != 0 {
        for l in &mut t.links {
            for e in [&mut l.a, &mut l.b] {
                if e.node == id {
                    e.iface.name = shift_name(&e.iface.name, -shift);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
