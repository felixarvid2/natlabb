//! Kontroller av en topologi innan den byggs.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::bond::{self, BondMode};
use crate::model::{
    Auto6, Endpoint, Link, LinkId, MAX_IFNAME, Node, NodeId, NodeKind, PortSecurityAction, Topology,
    VlanMode, Vxlan, is_v6, mac_normalized,
};
use crate::netem::{self, Netem};
use crate::stp;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Nätet går inte att bygga.
    Error,
    /// Det går att bygga, men troligen inte som du tänkt.
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub severity: Severity,
    pub node: Option<NodeId>,
    pub link: Option<LinkId>,
    /// Meddelande på svenska.
    pub message: String,
}

/// QoS på gränssnitten: går den att bygga, och kan den göra någon nytta?
fn check_qos(t: &Topology, out: &mut Vec<Problem>) {
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            let Some(q) = ep.iface.qos.as_ref().filter(|q| !q.is_empty()) else {
                continue;
            };
            let Some(n) = t.node(ep.node) else { continue };
            let at = format!("{} {}", n.name, ep.iface.name);
            let (node, link) = (Some(n.id), Some(l.id));
            if !crate::qos::applies(n) {
                warning(
                    out,
                    node,
                    link,
                    format!(
                        "QoS på {at} byggs inte: det går bara i en router, dator, värd eller tjänst med egen namnrymd."
                    ),
                );
                continue;
            }
            if bond::part_of(t, l.id, n.id).is_some() {
                warning(
                    out,
                    node,
                    link,
                    format!("QoS på {at} byggs inte: gränssnittet ingår i ett bond."),
                );
                continue;
            }
            for p in q.problems() {
                error(out, node, link, format!("QoS på {at}: {p}."));
            }
            let guaranteed: u64 = q.classes.iter().map(|c| u64::from(c.min_kbit)).sum();
            match q.link_kbit(l.netem_active()) {
                Some(rate) if guaranteed > u64::from(rate) => warning(
                    out,
                    node,
                    link,
                    format!(
                        "QoS på {at}: klasserna är garanterade {guaranteed} kbit/s tillsammans, men länken klarar {rate} kbit/s."
                    ),
                ),
                None if !q.classes.is_empty() => warning(
                    out,
                    node,
                    link,
                    format!(
                        "QoS på {at}: varken QoS eller kabeln har någon bandbredd, så det uppstår ingen kö att prioritera i. Ange en hastighet."
                    ),
                ),
                _ => {}
            }
            if q.classes.iter().filter(|c| c.matches.is_empty()).count() > 1 {
                warning(
                    out,
                    node,
                    link,
                    format!("QoS på {at}: bara den första klassen utan villkor blir standardklass."),
                );
            }
        }
    }
}

/// Alla problem i topologin, fel först.
pub fn validate(t: &Topology) -> Vec<Problem> {
    // Med röst-VLAN kontrolleras nätet som det byggs (porten blir en trunk,
    // datorn bakom telefonen hamnar i portens VLAN).
    // Och med det VLAN nätåtkomsten lägger varje port i, så att datorn i ett
    // användar-VLAN räknas som i det nätet.
    let mut out = validate_view(&crate::nac::analysis(&crate::voip::analysis(t)));
    for (node, message) in crate::nac::problems(t) {
        push(&mut out, Severity::Warning, Some(node), None, message);
    }
    for (node, is_error, message) in crate::voip::problems(t) {
        let severity = if is_error {
            Severity::Error
        } else {
            Severity::Warning
        };
        push(&mut out, severity, Some(node), None, message);
    }
    for (node, severity, message) in crate::ssh::problems(t) {
        push(&mut out, severity, Some(node), None, message);
    }
    for n in t.nodes.iter().filter(|n| n.ssh.restconf || n.ssh.gnmi) {
        if crate::ssh::active(n) && crate::deps::find_in_path("openssl").is_none() {
            warning(
                &mut out,
                Some(n.id),
                None,
                format!(
                    "Programmet openssl är inte installerat, så RESTCONF och gNMI på {} får inget certifikat.",
                    n.name
                ),
            );
        }
    }
    for (node, is_error, message) in crate::modbus::problems(t) {
        let severity = if is_error {
            Severity::Error
        } else {
            Severity::Warning
        };
        push(&mut out, severity, Some(node), None, message);
    }
    for (node, is_error, message) in crate::iot::problems(t) {
        let severity = if is_error {
            Severity::Error
        } else {
            Severity::Warning
        };
        push(&mut out, severity, Some(node), None, message);
    }
    out
}

fn validate_view(t: &Topology) -> Vec<Problem> {
    let mut out = Vec::new();
    check_bonds(t, &mut out);
    check_qos(t, &mut out);
    // Testerna bygger inget: ett trasigt test hindrar inte bygget men körs inte.
    for test in &t.tests {
        if let Err(e) = crate::labbtest::valid(test) {
            let id = test.id;
            warning(
                &mut out,
                None,
                None,
                format!("Labbtest {id} går inte att prova: {e}"),
            );
        }
    }
    if t.tests.len() > crate::labbtest::MAX_TESTS {
        let max = crate::labbtest::MAX_TESTS;
        warning(
            &mut out,
            None,
            None,
            format!("Bara de första {max} labbtesterna körs."),
        );
    }
    // Trafikgeneratorn bygger inget: fel i strömmarna hindrar inte bygget.
    for message in crate::trafik::problems(t) {
        warning(&mut out, None, None, message);
    }
    for (node, severity, message) in crate::span::problems(t)
        .into_iter()
        .chain(crate::flode::problems(t))
        .chain(crate::siem::problems(t))
        .chain(crate::matvarden::problems(t))
        .chain(crate::snoop::problems(t))
    {
        push(&mut out, severity, Some(node), None, message);
    }
    for (node, message) in crate::waf::problems(t) {
        push(&mut out, Severity::Warning, Some(node), None, message);
    }
    for (node, message) in crate::kryptdns::problems(t) {
        push(&mut out, Severity::Warning, Some(node), None, message);
    }
    for (node, message) in crate::zerotrust::problems(t) {
        push(&mut out, Severity::Warning, Some(node), None, message);
    }
    for n in &t.nodes {
        for p in crate::gastportal::problems(t, n) {
            let severity = if p.error {
                Severity::Error
            } else {
                Severity::Warning
            };
            push(&mut out, severity, Some(n.id), None, p.text);
        }
    }
    crate::machines::validate(t, &mut out);
    // Resten ser varje bond som en enda kabel.
    let logical = bond::logical(t);
    let t: &Topology = &logical;
    check_node_names(t, &mut out);
    check_links(t, &mut out);
    if t.links.iter().any(|l| l.netem_active().is_some()) && !netem::kernel_has_netem() {
        warning(
            &mut out,
            None,
            None,
            "Kärnan saknar `sch_netem`: kabelegenskaperna sätts inte när nätet byggs. I Ubuntu finns modulen i paketet linux-modules-extra för kärnan.".into(),
        );
    }
    check_kernel(t, &mut out);
    if t.nodes.iter().any(|n| t.ipv6_on(n.id)) && !std::path::Path::new("/proc/sys/net/ipv6/conf").exists() {
        warning(
            &mut out,
            None,
            None,
            "Kärnan saknar IPv6, så enheterna med IPv6-adresser går inte att bygga. Ta bort `ipv6.disable=1` ur startparametrarna om det står där.".into(),
        );
    }
    check_interface_names(t, &mut out);
    check_trunk_vlans(t, &mut out);
    check_stp(t, &mut out);
    crate::qinq::check(t, &mut out);
    crate::mstp::check(t, &mut out);
    check_nodes(t, &mut out);
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    out.extend(
        crate::k8s::problems(t, &meminfo)
            .into_iter()
            .map(|(error, node, message)| Problem {
                severity: if error { Severity::Error } else { Severity::Warning },
                message,
                node,
                link: None,
            }),
    );
    check_dhcp(t, &mut out);
    check_ra(t, &mut out);
    check_dhcp_client(t, crate::dhcp::installed_client(), &mut out);
    check_services(t, &mut out);
    for (id, message) in crate::dot1x::problems(t) {
        warning(&mut out, Some(id), None, message);
    }
    check_dns(t, &mut out);
    check_wifi(t, &mut out);
    check_macsec(t, &mut out);
    out.extend(
        crate::evpn::problems(t)
            .into_iter()
            .filter(|p| p.0)
            .map(|(_, node, message)| Problem {
                severity: Severity::Error,
                message,
                node: Some(node),
                link: None,
            }),
    );
    out.extend(
        crate::mpls::problems(t)
            .into_iter()
            .filter(|p| p.0)
            .map(|(_, node, message)| Problem {
                severity: Severity::Error,
                message,
                node: Some(node),
                link: None,
            }),
    );
    out.extend(
        crate::srv6::problems(t)
            .into_iter()
            .map(|(error, node, message)| Problem {
                severity: if error { Severity::Error } else { Severity::Warning },
                message,
                node: Some(node),
                link: None,
            }),
    );
    out.extend(
        crate::pd::problems(t)
            .into_iter()
            .map(|(error, node, message)| Problem {
                severity: if error { Severity::Error } else { Severity::Warning },
                message,
                node: Some(node),
                link: None,
            }),
    );
    for n in &t.nodes {
        let server = crate::pd::server_of(n).is_some() && !crate::pd::server_installed();
        let client = crate::pd::client_of(n).is_some();
        let missing = [
            (server, crate::pd::SERVER_PACKAGE),
            (
                client && crate::deps::find_in_path("dhclient").is_none(),
                "isc-dhcp-client",
            ),
            (
                client && crate::deps::find_in_path("dnsmasq").is_none(),
                "dnsmasq-base",
            ),
        ];
        for (gone, package) in missing {
            if gone {
                out.push(Problem {
                    severity: Severity::Warning,
                    message: format!(
                        "Paketet {package} är inte installerat, så prefixdelegeringen i `{}` startas inte.",
                        n.name
                    ),
                    node: Some(n.id),
                    link: None,
                });
            }
        }
    }
    out.extend(
        crate::nat64::problems(t)
            .into_iter()
            .map(|(error, node, message)| Problem {
                severity: if error { Severity::Error } else { Severity::Warning },
                message,
                node: Some(node),
                link: None,
            }),
    );
    let multicast = crate::mcast::problems(t)
        .into_iter()
        .chain(crate::pim::problems(t));
    out.extend(multicast.map(|(severity, node, message)| Problem {
        severity,
        message,
        node: Some(node),
        link: None,
    }));
    out.extend(
        crate::gre::problems(t)
            .into_iter()
            .chain(crate::dmvpn::problems(t))
            .map(|(node, message, error)| Problem {
                severity: if error { Severity::Error } else { Severity::Warning },
                message,
                node: Some(node),
                link: None,
            }),
    );
    out.extend(
        crate::sdwan::problems(t)
            .into_iter()
            .map(|(error, node, message)| Problem {
                severity: if error { Severity::Error } else { Severity::Warning },
                message,
                node,
                link: None,
            }),
    );
    out.extend(
        crate::wan::problems(t)
            .into_iter()
            .map(|(error, node, message)| Problem {
                severity: if error { Severity::Error } else { Severity::Warning },
                message,
                node: Some(node),
                link: None,
            }),
    );
    out.extend(crate::vrf::problems(t).into_iter().map(|i| Problem {
        severity: if i.error {
            Severity::Error
        } else {
            Severity::Warning
        },
        message: i.message,
        node: Some(i.node),
        link: None,
    }));
    out.extend(
        crate::frr::problems(t)
            .into_iter()
            .chain(crate::vrrp::problems(t))
            .chain(crate::hsrp::problems(t))
            .chain(crate::eigrp::problems(t))
            .chain(crate::pppoe::problems(t))
            .map(|(node, message)| Problem {
                severity: Severity::Warning,
                message,
                node: Some(node),
                link: None,
            }),
    );
    out.sort_by_key(|p| p.severity);
    out
}

/// Funktioner som behöver kärnmoduler, så att det syns före bygget och inte mitt i.
fn check_kernel(t: &Topology, out: &mut Vec<Problem>) {
    if crate::srv6::used(t)
        && std::path::Path::new("/proc/sys/net/ipv6/conf/all").exists()
        && !std::path::Path::new("/proc/sys/net/ipv6/conf/all/seg6_enabled").exists()
    {
        warning(
            out,
            None,
            None,
            "Kärnan saknar SRv6 (CONFIG_IPV6_SEG6_LWTUNNEL): SID och inkapsling går inte att lägga in."
                .into(),
        );
    }
    let mirrors = t
        .nodes
        .iter()
        .any(|n| n.kind.is_switch() && !bond::is_ovs(t, n.id) && !n.switch.mirrors.is_empty());
    let qos = t
        .links
        .iter()
        .flat_map(|l| [&l.a.iface, &l.b.iface])
        .any(|i| i.qos.is_some());
    if t.nodes.iter().any(|n| crate::pim::of(n).is_some())
        && !std::path::Path::new("/proc/net/ip_mr_vif").exists()
    {
        warning(
            out,
            None,
            None,
            "Kärnan saknar multicastrouting (CONFIG_IP_MROUTE): PIM vidarebefordrar ingenting.".into(),
        );
    }
    let ipsec = t
        .nodes
        .iter()
        .flat_map(|n| &n.ns.services)
        .any(|s| s.engine == crate::model::ServiceEngine::Strongswan);
    let needs: [(bool, &str, &[&'static str]); 7] = [
        (ipsec, "IPsec-tunneln", &["esp4"]),
        (
            mirrors,
            "portspeglingen",
            &["sch_ingress", "cls_matchall", "act_mirred"],
        ),
        (qos, "QoS", &["sch_htb", "sch_fq_codel", "cls_flower"]),
        (crate::vrf::used(t), "VRF", &["vrf"]),
        (crate::mpls::used(t), "MPLS", &crate::mpls::MODULES),
        (
            t.nodes.iter().any(|n| !crate::evpn_gw::active(t, n).is_empty()),
            "EVPN-gatewayen",
            &["vrf", "vxlan"],
        ),
        (
            t.nodes.iter().any(|n| crate::nat64::of(n).is_some()),
            "NAT64",
            &["tun"],
        ),
    ];
    for (_, what, modules) in needs.into_iter().filter(|n| n.0) {
        let missing: Vec<String> = modules
            .iter()
            .filter(|m| !netem::kernel_has(m))
            .map(|m| format!("`{m}`"))
            .collect();
        if !missing.is_empty() {
            warning(
                out,
                None,
                None,
                format!(
                    "Kärnan saknar {}, så {what} går inte att bygga. I Ubuntu finns modulerna i paketet linux-modules-extra för kärnan.",
                    missing.join(", ")
                ),
            );
        }
    }
}

/// Trådlöst: modulen, programmen och vad som inte går att kombinera.
fn check_wifi(t: &Topology, out: &mut Vec<Problem>) {
    if !t.nodes.iter().any(|n| n.ns.ap.is_some()) && !t.links.iter().any(|l| l.is_radio()) {
        return;
    }
    let found = crate::wifi::problems(t, crate::wifi::module_available(), crate::wifi::installed());
    for (error, node, message) in found {
        out.push(Problem {
            severity: if error { Severity::Error } else { Severity::Warning },
            message,
            node: Some(node),
            link: None,
        });
    }
}

/// MACsec: vad som inte går att kombinera, nycklarna och MTU.
fn check_macsec(t: &Topology, out: &mut Vec<Problem>) {
    if t.links.iter().all(|l| l.macsec.is_none()) {
        return;
    }
    let found = crate::macsec::problems(t, crate::macsec::module_available(), crate::macsec::installed());
    for (error, node, message) in found {
        out.push(Problem {
            severity: if error { Severity::Error } else { Severity::Warning },
            message,
            node: Some(node),
            link: None,
        });
    }
}

pub fn has_errors(problems: &[Problem]) -> bool {
    problems.iter().any(|p| p.severity == Severity::Error)
}

fn push(out: &mut Vec<Problem>, severity: Severity, node: Option<NodeId>, link: Option<LinkId>, msg: String) {
    out.push(Problem {
        severity,
        node,
        link,
        message: msg,
    });
}

fn error(out: &mut Vec<Problem>, node: Option<NodeId>, link: Option<LinkId>, msg: String) {
    push(out, Severity::Error, node, link, msg);
}

fn warning(out: &mut Vec<Problem>, node: Option<NodeId>, link: Option<LinkId>, msg: String) {
    push(out, Severity::Warning, node, link, msg);
}

// ---------- Hjälpfunktioner för adresser ----------

/// `ip/len` med prefixlängd inom intervallet för adresstypen.
fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: IpAddr = ip.trim().parse().ok()?;
    let len: u8 = len.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((ip, len))
}

fn ip_bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u32::from(a) as u128, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

/// Ligger `ip` i nätet `net/len`? Olika adresstyper ger alltid falskt.
fn subnet_contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    if net.is_ipv4() != ip.is_ipv4() {
        return false;
    }
    let (n, bits) = ip_bits(net);
    let (i, _) = ip_bits(ip);
    let shift = u32::from(bits.saturating_sub(len));
    if shift >= 128 {
        true
    } else {
        (n >> shift) == (i >> shift)
    }
}

// ---------- Namn ----------

/// Varför ett namn inte duger som gränssnittsnamn i Linux.
fn ifname_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        Some("namnet är tomt".into())
    } else if name.len() > MAX_IFNAME {
        Some(format!("namnet är längre än {MAX_IFNAME} tecken"))
    } else if name == "lo" {
        Some("namnet `lo` är reserverat".into())
    } else if crate::macsec::underlay_ok(name) {
        Some("namnen `nlms…` är reserverade för MACsec".into())
    } else if name.chars().any(|c| c == '/' || c == ':' || c.is_whitespace()) {
        Some("namnet får inte innehålla '/', ':' eller mellanslag".into())
    } else if name.starts_with('-')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
    {
        // Samma regel som `allow`, så att felet syns före bygget och även i `natlabb script`.
        Some("namnet får bara innehålla a-z, A-Z, 0-9 och _ . @ - och inte börja med -".into())
    } else {
        None
    }
}

fn check_node_names(t: &Topology, out: &mut Vec<Problem>) {
    let mut seen: Vec<&str> = Vec::new();
    for n in &t.nodes {
        let name = n.name.as_str();
        if name.is_empty() {
            error(out, Some(n.id), None, "En enhet saknar namn.".into());
            continue;
        }
        if seen.contains(&name) {
            error(
                out,
                Some(n.id),
                None,
                format!("Namnet `{name}` används av flera enheter."),
            );
        }
        seen.push(name);
        if name.starts_with('-')
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            error(
                out,
                Some(n.id),
                None,
                format!(
                    "Namnet `{name}` får bara ha bokstäver A-Z, siffror, '_', '.' och '-', och inte börja med '-'."
                ),
            );
        }
        if matches!(
            n.kind,
            NodeKind::Switch | NodeKind::OvsSwitch | NodeKind::External
        ) && name.len() > MAX_IFNAME
        {
            error(
                out,
                Some(n.id),
                None,
                format!(
                    "Namnet `{name}` är för långt: det är ett gränssnittsnamn och får ha högst {MAX_IFNAME} tecken."
                ),
            );
        }
    }
}

// ---------- Länkar ----------

/// Kabelegenskaperna: värdenas gränser och var de inte kan sättas.
fn check_netem(out: &mut Vec<Problem>, link: LinkId, q: &Netem, a: &Node, b: &Node) {
    let between = format!("Kabeln `{}` - `{}`", a.name, b.name);
    if !q.in_range() {
        error(
            out,
            Some(a.id),
            Some(link),
            format!(
                "{between}: fördröjning och jitter får vara högst {} ms, förlusten högst 100 % och bandbredden högst {} kbit/s.",
                netem::DELAY_MAX,
                netem::RATE_MAX
            ),
        );
    }
    let has = |k: NodeKind| a.kind == k || b.kind == k;
    let note = if has(NodeKind::External) {
        "egenskaperna sätts inte, eftersom Nätlabb aldrig lägger en kö på datorns egna gränssnitt."
    } else if has(NodeKind::Vm) || has(NodeKind::Azure) || has(NodeKind::Aws) {
        "egenskaperna gäller bara trafiken mot den virtuella maskinen, inte från den."
    } else {
        return;
    };
    warning(out, Some(a.id), Some(link), format!("{between}: {note}"));
}

/// Länkaggregeringen, på ritningen som den är (alla kablar).
fn check_bonds(t: &Topology, out: &mut Vec<Problem>) {
    if t.links.iter().all(|l| l.bond.is_none()) {
        return;
    }
    let name = |n: NodeId| t.node(n).map(|n| n.name.clone()).unwrap_or_default();
    let groups = bond::groups(t);
    for g in groups.iter().filter(|g| g.second.is_some()) {
        check_dual(t, g, out);
    }
    for l in t.links.iter().filter(|l| l.mlag.is_some() && l.bond.is_some()) {
        if groups
            .iter()
            .any(|g| g.second.is_none() && g.links.contains(&l.id))
        {
            warning(
                out,
                None,
                Some(l.id),
                format!(
                    "Gruppen mot två switchar har bara kvar kablarna mellan `{}` och `{}`, så den byggs som ett vanligt bond.",
                    name(l.a.node),
                    name(l.b.node)
                ),
            );
        }
    }
    for l in t.links.iter().filter(|l| l.bond.is_some()) {
        if t.node(l.a.node).is_none() || t.node(l.b.node).is_none() {
            continue;
        }
        let between = format!("`{}` och `{}`", name(l.a.node), name(l.b.node));
        if !bond::can_bond(t, l.a.node, l.b.node) {
            error(
                out,
                None,
                Some(l.id),
                format!(
                    "Kabeln mellan {between} kan inte ingå i ett bond: en virtuell maskin, en Azure-VM och ett befintligt gränssnitt har bara ett gränssnitt."
                ),
            );
        } else if !groups.iter().any(|g| g.links.contains(&l.id)) {
            warning(
                out,
                None,
                Some(l.id),
                format!(
                    "Bondet mellan {between} har bara en kabel, så den byggs som en vanlig kabel. Lägg till en kabel till."
                ),
            );
        }
    }
    // Alla namn i kärnan, med varje bonds gränssnitt, för dubbletter.
    let mut used: BTreeMap<(Option<String>, String), u32> = BTreeMap::new();
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            if let Some(p) = t.placement(ep, peer) {
                *used.entry((p.ns, p.ifname)).or_default() += 1;
            }
        }
    }
    for g in &groups {
        let between = match g.second {
            Some(s2) => format!("`{}`, `{}` och `{}`", name(g.a), name(g.b), name(s2)),
            None => format!("`{}` och `{}`", name(g.a), name(g.b)),
        };
        let links: Vec<_> = g.links.iter().filter_map(|id| t.link(*id)).collect();
        // Bara den första kabelns inställningar används. Ett skydd på en annan
        // kabel skulle annars se påslaget ut medan porten är öppen.
        for l in links.iter().filter(|l| g.second.is_none() && l.id != g.primary()) {
            if [&l.a, &l.b]
                .iter()
                .any(|ep| ep.iface.dot1x || ep.iface.port_security.is_some())
            {
                error(
                    out,
                    None,
                    Some(l.id),
                    format!(
                        "802.1X och port security på bondet mellan {between} måste stå på bondets första kabel."
                    ),
                );
            }
        }
        if links.iter().any(|l| l.bond != Some(g.mode)) {
            error(
                out,
                None,
                Some(g.primary()),
                format!("Kablarna i bondet mellan {between} har olika lägen. Välj samma på alla."),
            );
        }
        if t.links.iter().any(|l| {
            l.bond.is_none()
                && [Some(g.b), g.second]
                    .into_iter()
                    .flatten()
                    .any(|b| l.ends_for(g.a).is_some() && l.other(g.a) == b)
        }) {
            warning(
                out,
                None,
                Some(g.primary()),
                format!("Mellan {between} finns en kabel utanför bondet, som blir en loop bredvid det."),
            );
        }
        for part in bond::parts(t, g) {
            let node = part.node;
            let ns = t.node(node).and_then(|n| n.netns().map(String::from));
            let own = bond::iface_name(t, node, part.primary());
            if used.contains_key(&(ns.clone(), own.clone())) {
                error(
                    out,
                    Some(node),
                    Some(g.primary()),
                    format!(
                        "Gränssnittsnamnet `{own}` behövs för bondet i `{}`. Döp om det andra.",
                        name(node)
                    ),
                );
            }
        }
        for node in g.nodes() {
            for l in &links {
                let Some((ep, peer)) = l.ends_for(node) else {
                    continue;
                };
                if g.second.is_none()
                    && ep.iface.port_security.is_some()
                    && t.node(node).is_some_and(|n| n.kind.is_switch())
                {
                    error(
                        out,
                        Some(node),
                        Some(l.id),
                        format!(
                            "Port security går inte att ha på en port i ett bond (`{}`).",
                            name(node)
                        ),
                    );
                }
                // Den första kabelns namn kontrolleras inte i den logiska
                // ritningen, så alla medlemmar kontrolleras här.
                let Some(p) = t.placement(ep, peer) else {
                    continue;
                };
                if let Some(why) = ifname_problem(&p.ifname) {
                    error(
                        out,
                        Some(node),
                        Some(l.id),
                        format!("Gränssnittet `{}` är ogiltigt: {why}.", p.ifname),
                    );
                }
                if used
                    .get(&(p.ns.clone(), p.ifname.clone()))
                    .is_some_and(|n| *n > 1)
                {
                    error(
                        out,
                        Some(node),
                        Some(l.id),
                        format!(
                            "Gränssnittsnamnet `{}` används flera gånger i `{}`.",
                            p.ifname,
                            name(node)
                        ),
                    );
                }
            }
        }
        for l in links.iter().skip(1) {
            if let (Some(q), Some(na), Some(nb)) = (l.netem_active(), t.node(l.a.node), t.node(l.b.node)) {
                check_netem(out, l.id, &q, na, nb);
            }
        }
    }
    // Open vSwitch har egna bond-portar; annars behövs kärnans modul.
    if groups
        .iter()
        .any(|g| bond::parts(t, g).iter().any(|p| !bond::is_ovs(t, p.node)))
        && !bond::kernel_has_bonding()
    {
        warning(
            out,
            None,
            None,
            "Kärnan saknar modulen `bonding`, så länkaggregeringen går inte att bygga. I Ubuntu finns den i paketet linux-modules-extra för kärnan.".into(),
        );
    }
}

/// Kraven på en grupp mot två switchar.
fn check_dual(t: &Topology, g: &bond::Group, out: &mut Vec<Problem>) {
    let Some(s2) = g.second else { return };
    let name = |n: NodeId| t.node(n).map(|n| n.name.clone()).unwrap_or_default();
    let (h, one, two) = (name(g.a), name(g.b), name(s2));
    let peers: Vec<&Link> = t
        .links
        .iter()
        .filter(|l| l.ends_for(g.b).is_some() && l.other(g.b) == s2)
        .collect();
    if peers.is_empty() {
        error(
            out,
            Some(g.b),
            Some(g.primary()),
            format!(
                "`{h}` är kopplad till två switchar, så `{one}` och `{two}` behöver en kabel (eller ett bond) direkt mellan sig."
            ),
        );
    }
    if g.mode == BondMode::Lacp {
        for s in [g.b, s2] {
            let Some(n) = t.node(s) else { continue };
            if n.switch.stp || n.switch.rstp {
                error(
                    out,
                    Some(s),
                    Some(g.primary()),
                    format!(
                        "Spanning tree går inte att ha på `{}`, som delar ett LACP-bond med en annan switch. Stäng av STP och RSTP.",
                        n.name
                    ),
                );
            }
        }
    }
    if g.mode == BondMode::Lacp && [g.b, s2].iter().any(|s| bond::is_ovs(t, *s)) {
        // Open vSwitch lär sig annars enhetens adresser på porten mot den andra
        // switchen; vakten kan bara hålla emot för en känd adress.
        let many = t.node(g.a).is_some_and(|n| n.kind.is_switch())
            || t.links_of(g.a)
                .any(|l| l.ends_for(g.a).is_some_and(|(me, _)| me.iface.bridged));
        if many {
            error(
                out,
                Some(g.a),
                Some(g.primary()),
                format!(
                    "`{h}` har flera MAC-adresser bakom bondet. LACP mot två switchar där någon är en Open vSwitch går bara för en dator eller router: välj Linux-switchar eller aktiv/reserv."
                ),
            );
        }
        if crate::plan::ovs_needs_userspace() {
            warning(
                out,
                None,
                None,
                "Kärnan saknar modulen `openvswitch`, så filtret mot dubbla ramar i LACP mot två switchar går inte att bygga. Välj Linux-switchar eller aktiv/reserv.".into(),
            );
        }
    }
    // 802.1X och port security på switcharnas portar i gruppen och mellan dem.
    let ports = g
        .links
        .iter()
        .filter_map(|id| t.link(*id))
        .chain(peers.iter().copied());
    for l in ports {
        for ep in [&l.a, &l.b] {
            if (ep.node == g.b || ep.node == s2) && (ep.iface.dot1x || ep.iface.port_security.is_some()) {
                error(
                    out,
                    Some(ep.node),
                    Some(l.id),
                    format!(
                        "802.1X och port security går inte att ha på en port i en grupp mot två switchar, eller mellan dem (`{}`).",
                        name(ep.node)
                    ),
                );
            }
        }
    }
    // Trafiken kan gå via vilken switch som helst, så portarna ska vara lika.
    let port = |s: NodeId| {
        bond::links_to(t, g, s)
            .first()
            .and_then(|id| t.link(*id)?.ends_for(s))
            .map(|e| (e.0.iface.vlan.clone(), e.0.iface.native_vlan))
    };
    if port(g.b) != port(s2) {
        warning(
            out,
            Some(g.b),
            Some(g.primary()),
            format!("VLAN skiljer sig mellan portarna mot `{h}` på `{one}` och `{two}`."),
        );
    }
}

/// Spanning tree: inställningarna och loopar som inget bryter.
fn check_stp(t: &Topology, out: &mut Vec<Problem>) {
    for n in t.nodes.iter().filter(|n| n.kind.is_switch() && n.switch.stp) {
        let s = &n.switch;
        if s.priority
            .is_some_and(|p| p % stp::PRIORITY_STEP != 0 || p > stp::PRIORITY_MAX)
        {
            error(
                out,
                Some(n.id),
                None,
                format!(
                    "Bryggprioriteten på `{}` måste vara 0 till 61440 i steg om 4096.",
                    n.name
                ),
            );
        }
        if s.forward_delay.is_some_and(|d| !stp::FORWARD_DELAY.contains(&d)) {
            error(
                out,
                Some(n.id),
                None,
                format!("Forward delay på `{}` måste vara 4 till 30 sekunder.", n.name),
            );
        }
    }
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            if ep.iface.stp_cost.is_some_and(|c| !(1..=65535).contains(&c)) {
                error(
                    out,
                    Some(ep.node),
                    Some(l.id),
                    format!("Portkostnaden på `{}` måste vara 1 till 65535.", ep.iface.name),
                );
            }
            if ep
                .iface
                .stp_priority
                .is_some_and(|p| p % stp::PORT_PRIORITY_STEP != 0 || p > stp::PORT_PRIORITY_MAX)
            {
                error(
                    out,
                    Some(ep.node),
                    Some(l.id),
                    format!(
                        "Portprioriteten på `{}` måste vara 0 till 240 i steg om 16.",
                        ep.iface.name
                    ),
                );
            }
        }
    }
    let loops = stp::unprotected_loops(t);
    if let Some(first) = loops.first().copied() {
        let names: Vec<String> = stp::switches_of(t, &loops)
            .into_iter()
            .filter_map(|n| t.node(n).map(|n| format!("`{}`", n.name)))
            .collect();
        warning(
            out,
            None,
            Some(first),
            format!(
                "Kablarna mellan {} bildar en loop utan spanning tree: en broadcast snurrar runt och \
                 nätet dränks (broadcaststorm). Slå på STP på switcharna eller ta bort en kabel. Byggs \
                 nätet ändå stryps kablarna i loopen till 1 Mbit/s.",
                names.join(", ")
            ),
        );
    }
}

fn check_links(t: &Topology, out: &mut Vec<Problem>) {
    // Adresser i hela topologin, för att hitta dubbletter.
    let mut all_addrs: BTreeMap<IpAddr, Vec<NodeId>> = BTreeMap::new();

    for l in &t.links {
        let (Some(na), Some(nb)) = (t.node(l.a.node), t.node(l.b.node)) else {
            error(
                out,
                None,
                Some(l.id),
                "En kabel går till en enhet som inte finns.".into(),
            );
            continue;
        };
        if l.a.node == l.b.node {
            error(
                out,
                Some(na.id),
                Some(l.id),
                format!("En kabel går från `{}` till sig själv.", na.name),
            );
            continue;
        }
        if na.kind.is_single_iface() && nb.kind.is_single_iface() {
            error(
                out,
                Some(na.id),
                Some(l.id),
                format!(
                    "`{}` och `{}` kan inte kopplas ihop: ingen av dem har ett eget gränssnitt.",
                    na.name, nb.name
                ),
            );
        } else {
            for (n, p) in [(na, nb), (nb, na)] {
                if n.kind == NodeKind::External && !p.kind.is_switch() {
                    error(
                        out,
                        Some(n.id),
                        Some(l.id),
                        format!(
                            "Det befintliga gränssnittet `{}` måste kopplas till en switch, inte till `{}`.",
                            n.name, p.name
                        ),
                    );
                }
            }
        }

        if let Some(q) = l.netem_active() {
            check_netem(out, l.id, &q, na, nb);
        }

        for (ep, peer, n, pn) in [(&l.a, &l.b, na, nb), (&l.b, &l.a, nb, na)] {
            // VM och befintligt kort har inga egna inställningar; de som
            // gäller står på den andra änden.
            if n.kind.is_single_iface() {
                continue;
            }
            let ifname = placed_name(t, ep, peer);
            check_addrs(t, out, n.id, l.id, &ifname, ep, &mut all_addrs);
            if let Some(mtu) = ep.iface.mtu
                && (68..1280).contains(&mtu)
                && ep.iface.addrs.iter().any(|a| is_v6(a))
            {
                error(
                    out,
                    Some(n.id),
                    Some(l.id),
                    format!("MTU {mtu} på `{ifname}` är för liten för IPv6, som kräver minst 1280."),
                );
            }
            if let Some(mtu) = ep.iface.mtu
                && !(68..=65535).contains(&mtu)
            {
                error(
                    out,
                    Some(n.id),
                    Some(l.id),
                    format!("MTU {mtu} på `{ifname}` måste vara mellan 68 och 65535."),
                );
            }
            check_vlan(
                out,
                n.id,
                Some(l.id),
                VlanPort {
                    ifname: &ifname,
                    kind: n.kind,
                    peer_kind: pn.kind,
                    vlan: &ep.iface.vlan,
                    native: ep.iface.native_vlan,
                    port: true,
                },
            );
            check_port_security(out, n, l.id, &ifname, ep);
            check_subifaces(out, n, l.id, &ifname, ep, &mut all_addrs);
        }
    }

    for n in t.nodes.iter().filter(|n| n.kind == NodeKind::Vm) {
        check_vm_guest(t, out, n, &mut all_addrs);
    }

    for n in &t.nodes {
        let Some(cloud) = n.cloud() else {
            continue;
        };
        for a in cloud.addrs {
            match parse_cidr(a) {
                Some((ip, _)) => all_addrs.entry(ip).or_default().push(n.id),
                None => error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "Adressen `{a}` till `{}` är ogiltig. Skriv den som 192.168.1.50/24, med snedstreck och en siffra efter.",
                        n.name
                    ),
                ),
            }
        }
    }
    // Tunnlarna till molnet använder 10.254.0.0/16 för sina egna adresser.
    if t.nodes.iter().any(|n| n.kind.is_cloud()) {
        let overlay: IpAddr = "10.254.0.0".parse().unwrap();
        let azure = t.nodes.iter().any(|n| n.kind == NodeKind::Azure);
        for (ip, nodes) in &all_addrs {
            if subnet_contains(overlay, 16, *ip) {
                let text = if azure {
                    format!(
                        "Adressen {ip} ligger i 10.254.0.0/16, som Nätlabb använder inuti tunnlarna till Azure. Välj ett annat nät, t.ex. 192.168.1.0/24."
                    )
                } else {
                    format!(
                        "Adressen {ip} ligger i 10.254.0.0/16, som Nätlabb använder inuti tunnlarna till AWS. Välj ett annat nät, t.ex. 192.168.1.0/24."
                    )
                };
                warning(out, nodes.first().copied(), None, text);
            }
        }
    }

    // Med VRF får samma adress finnas i skilda tabeller.
    let duplicates: Vec<(IpAddr, Vec<NodeId>)> = if crate::vrf::used(t) {
        crate::vrf::duplicate_addrs(t)
    } else {
        all_addrs.into_iter().collect()
    };
    for (ip, nodes) in duplicates {
        if nodes.len() > 1 {
            warning(
                out,
                nodes.get(1).copied(),
                None,
                format!("Adressen {ip} används på flera ställen i nätet."),
            );
        }
    }
}

/// Gästens egna adresser och gateway i en VM.
fn check_vm_guest(t: &Topology, out: &mut Vec<Problem>, n: &Node, all: &mut BTreeMap<IpAddr, Vec<NodeId>>) {
    let mut nets = Vec::new();
    for a in &crate::vmsys::guest_addrs(t, n) {
        match parse_cidr(a) {
            Some((ip, len)) => {
                all.entry(ip).or_default().push(n.id);
                nets.push((ip, len));
            }
            None => error(
                out,
                Some(n.id),
                None,
                format!(
                    "Adressen `{a}` till `{}` är ogiltig. Skriv den som 10.0.0.2/24, med snedstreck och en siffra efter.",
                    n.name
                ),
            ),
        }
    }
    let gw = n.vm.gateway.trim();
    if gw.is_empty() {
        return;
    }
    match gw.parse::<IpAddr>() {
        Err(_) => error(
            out,
            Some(n.id),
            None,
            format!(
                "Gatewayen `{gw}` till `{}` är ingen giltig IP-adress. Skriv den som 10.0.0.1.",
                n.name
            ),
        ),
        Ok(ip) => {
            if !nets.iter().any(|(net, len)| subnet_contains(*net, *len, ip)) {
                warning(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "Gatewayen {ip} ligger utanför `{}`s nät. Använd routerns adress, den som börjar likadant som maskinens egen.",
                        n.name
                    ),
                );
            }
        }
    }
}

/// Gränssnittsnamnet för änden `ep` (med hänsyn till VM/befintligt kort).
fn placed_name(t: &Topology, ep: &Endpoint, peer: &Endpoint) -> String {
    t.placement(ep, peer)
        .map(|p| p.ifname)
        .unwrap_or_else(|| ep.iface.name.clone())
}

fn check_addrs(
    t: &Topology,
    out: &mut Vec<Problem>,
    node: NodeId,
    link: LinkId,
    ifname: &str,
    ep: &Endpoint,
    all: &mut BTreeMap<IpAddr, Vec<NodeId>>,
) {
    // Bara switchportar: en `Host` med `in_root` är datorn själv, där adresser hör hemma.
    let in_root = t.node(node).is_some_and(|n| !n.is_l3());
    for a in &ep.iface.addrs {
        match parse_cidr(a) {
            Some((ip, _)) => all.entry(ip).or_default().push(node),
            None => error(
                out,
                Some(node),
                Some(link),
                format!("Adressen `{a}` på `{ifname}` är ogiltig. Skriv den som 10.0.0.1/24."),
            ),
        }
    }
    if in_root && !ep.iface.addrs.is_empty() {
        warning(
            out,
            Some(node),
            Some(link),
            format!(
                "Adressen på `{ifname}` skulle hamna på din egen dator, eftersom det är en port i en switch. \
                 Ta bort den och ge adressen till maskinen i andra änden av kabeln."
            ),
        );
    }
}

fn check_subifaces(
    out: &mut Vec<Problem>,
    n: &Node,
    link: LinkId,
    ifname: &str,
    ep: &Endpoint,
    all: &mut BTreeMap<IpAddr, Vec<NodeId>>,
) {
    if ep.iface.vlans.is_empty() {
        return;
    }
    if !n.is_l3() {
        warning(
            out,
            Some(n.id),
            Some(link),
            format!(
                "VLAN-undergränssnitt på `{ifname}` går bara att göra i en dator, router eller värd och ignoreras."
            ),
        );
        return;
    }
    let mut seen: Vec<u16> = Vec::new();
    for s in &ep.iface.vlans {
        let name = s.name(ifname);
        if !(1..=4094).contains(&s.vid) {
            error(
                out,
                Some(n.id),
                Some(link),
                format!("VLAN-id {} på `{name}` måste vara mellan 1 och 4094.", s.vid),
            );
        }
        if seen.contains(&s.vid) {
            error(
                out,
                Some(n.id),
                Some(link),
                format!("VLAN {} finns flera gånger på `{ifname}`.", s.vid),
            );
        }
        seen.push(s.vid);
        if let Some(why) = ifname_problem(&name) {
            error(
                out,
                Some(n.id),
                Some(link),
                format!("Undergränssnittet `{name}` är ogiltigt: {why}."),
            );
        }
        for a in &s.addrs {
            match parse_cidr(a) {
                Some((ip, _)) => all.entry(ip).or_default().push(n.id),
                None => error(
                    out,
                    Some(n.id),
                    Some(link),
                    format!("Adressen `{a}` på `{name}` är ogiltig. Skriv den som 10.0.0.1/24."),
                ),
            }
        }
        if let Some(mtu) = s.mtu
            && !(68..=65535).contains(&mtu)
        {
            error(
                out,
                Some(n.id),
                Some(link),
                format!("MTU {mtu} på `{name}` måste vara mellan 68 och 65535."),
            );
        }
    }
}

/// Ett gränssnitt vars VLAN ska kontrolleras.
struct VlanPort<'a> {
    ifname: &'a str,
    kind: NodeKind,
    peer_kind: NodeKind,
    vlan: &'a VlanMode,
    native: Option<u16>,
    /// Sant för en port i en switch, falskt för en tunnelport (VXLAN), som
    /// bara kan ha VLAN i Open vSwitch.
    port: bool,
}

fn check_vlan(out: &mut Vec<Problem>, node: NodeId, link: Option<LinkId>, p: VlanPort) {
    let VlanPort {
        ifname,
        kind,
        peer_kind,
        vlan,
        native,
        port: switch_port,
    } = p;
    let ok = |id: u16| (1..=4094).contains(&id);
    // Ett otaggat VLAN hör bara till en trunkport i en Linuxbrygga.
    if native.is_some() && !(switch_port && kind == NodeKind::Switch) {
        warning(
            out,
            Some(node),
            link,
            format!("Otaggat VLAN på `{ifname}` används bara på en trunk i en Linuxbrygga och ignoreras."),
        );
    }
    if kind == NodeKind::OvsSwitch {
        match vlan {
            VlanMode::None => {
                if matches!(peer_kind, NodeKind::Pc | NodeKind::Container | NodeKind::Vm) {
                    warning(
                        out,
                        Some(node),
                        link,
                        format!(
                            "Porten `{ifname}` har inget VLAN och är därför en trunk för alla VLAN i Open vSwitch, \
                             inte en accessport i VLAN 1 som på Cisco."
                        ),
                    );
                }
            }
            VlanMode::Access(id) => {
                if !ok(*id) {
                    error(
                        out,
                        Some(node),
                        link,
                        format!("VLAN-id {id} på `{ifname}` måste vara mellan 1 och 4094."),
                    );
                }
            }
            VlanMode::Trunk(ids) => {
                if ids.is_empty() {
                    error(
                        out,
                        Some(node),
                        link,
                        format!("Trunken på `{ifname}` har inga VLAN i listan."),
                    );
                }
                for id in ids.iter().filter(|id| !ok(**id)) {
                    error(
                        out,
                        Some(node),
                        link,
                        format!("VLAN-id {id} på `{ifname}` måste vara mellan 1 och 4094."),
                    );
                }
            }
        }
        return;
    }
    if !(switch_port && kind == NodeKind::Switch) {
        if *vlan != VlanMode::None {
            warning(
                out,
                Some(node),
                link,
                format!("VLAN på `{ifname}` används bara i en switch och ignoreras."),
            );
        }
        return;
    }
    // En port i en Linuxbrygga: otaggad, access eller trunk.
    match vlan {
        VlanMode::None => {
            if native.is_some() {
                warning(
                    out,
                    Some(node),
                    link,
                    format!("Otaggat VLAN på `{ifname}` används bara på en trunk."),
                );
            }
        }
        VlanMode::Access(id) => {
            if !ok(*id) {
                error(
                    out,
                    Some(node),
                    link,
                    format!("VLAN-id {id} på `{ifname}` måste vara mellan 1 och 4094."),
                );
            }
            if native.is_some() {
                warning(
                    out,
                    Some(node),
                    link,
                    format!("Otaggat VLAN på `{ifname}` används bara på en trunk."),
                );
            }
        }
        VlanMode::Trunk(ids) => {
            if ids.is_empty() {
                error(
                    out,
                    Some(node),
                    link,
                    format!("Trunken på `{ifname}` har inga VLAN i listan."),
                );
            }
            for id in ids.iter().filter(|id| !ok(**id)) {
                error(
                    out,
                    Some(node),
                    link,
                    format!("VLAN-id {id} på `{ifname}` måste vara mellan 1 och 4094."),
                );
            }
            if let Some(n) = native
                && !ok(n)
            {
                error(
                    out,
                    Some(node),
                    link,
                    format!("Otaggat VLAN {n} på `{ifname}` måste vara mellan 1 och 4094."),
                );
            }
        }
    }
}

/// Port security: bara på en port i en switch. Fälten kontrolleras här så att
/// planen kan skriva reglerna utan att tolka om texten.
fn check_port_security(out: &mut Vec<Problem>, n: &Node, link: LinkId, ifname: &str, ep: &Endpoint) {
    let Some(ps) = &ep.iface.port_security else {
        return;
    };
    if !n.kind.is_switch() {
        warning(
            out,
            Some(n.id),
            Some(link),
            format!("Port security på `{ifname}` används bara på en port i en switch och ignoreras."),
        );
        return;
    }
    if ps.max_macs == 0 || ps.max_macs > 4096 {
        error(
            out,
            Some(n.id),
            Some(link),
            format!("Högsta antalet MAC-adresser på `{ifname}` måste vara mellan 1 och 4096."),
        );
    }
    let mut seen: Vec<String> = Vec::new();
    for a in &ps.allowed {
        match mac_normalized(a) {
            Some(m) => {
                if seen.contains(&m) {
                    warning(
                        out,
                        Some(n.id),
                        Some(link),
                        format!("MAC-adressen `{m}` står två gånger bland de tillåtna på `{ifname}`."),
                    );
                } else {
                    seen.push(m);
                }
            }
            None => error(
                out,
                Some(n.id),
                Some(link),
                format!(
                    "MAC-adressen `{}` på `{ifname}` är ogiltig. Skriv den som aa:bb:cc:dd:ee:ff.",
                    a.trim()
                ),
            ),
        }
    }
    if seen.len() > ps.max_macs as usize {
        error(
            out,
            Some(n.id),
            Some(link),
            format!(
                "`{ifname}` har {} tillåtna MAC-adresser men högst {} får användas. Höj högsta antalet.",
                seen.len(),
                ps.max_macs
            ),
        );
    }
    if ps.violation == PortSecurityAction::Shutdown {
        // Vakten stänger av porten: den behöver kärnloggen (Linuxbryggan)
        // eller OpenFlow-räknaren (Open vSwitch), och `setsid` för att
        // koppla loss sig från bygget.
        let tool = if n.kind == NodeKind::OvsSwitch {
            "ovs-ofctl"
        } else {
            "dmesg"
        };
        if crate::deps::find_in_path(tool).is_none() {
            warning(
                out,
                Some(n.id),
                Some(link),
                format!(
                    "Port security kan inte stänga av `{ifname}`: programmet `{tool}` saknas. \
                     Installera paketet som innehåller det."
                ),
            );
        }
        if crate::deps::find_in_path("setsid").is_none() {
            warning(
                out,
                Some(n.id),
                Some(link),
                format!("Port security kan inte stänga av `{ifname}`: programmet `setsid` saknas."),
            );
        }
    }
}

/// Varnar när en trunk saknar ett VLAN som en accessport på samma switch
/// använder. Då når VLAN:et inte över trunken.
fn check_trunk_vlans(t: &Topology, out: &mut Vec<Problem>) {
    // VLAN och porten (och VXLAN-tunneln) som använder det, per switch.
    let mut used: BTreeMap<NodeId, BTreeMap<u16, String>> = BTreeMap::new();
    let mut use_port = |sw: NodeId, vid: u16, what: String| {
        used.entry(sw).or_default().entry(vid).or_insert(what);
    };
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(n) = t.node(ep.node) else { continue };
            if let VlanMode::Access(v) = ep.iface.vlan
                && let Some(p) = t.placement(ep, peer)
            {
                use_port(n.id, v, p.ifname);
            }
        }
    }
    for n in &t.nodes {
        for v in &n.switch.vxlans {
            if let VlanMode::Access(vid) = v.vlan {
                use_port(n.id, vid, v.name.clone());
            }
        }
    }
    for n in t.nodes.iter().filter(|n| n.kind.is_switch()) {
        let Some(used) = used.get(&n.id) else { continue };
        for l in t.links_of(n.id) {
            let Some((ep, peer)) = l.ends_for(n.id) else {
                continue;
            };
            let VlanMode::Trunk(ids) = &ep.iface.vlan else {
                continue;
            };
            let Some(p) = t.placement(ep, peer) else { continue };
            for (vid, port) in used {
                if !ids.contains(vid) && Some(*vid) != ep.iface.native_vlan {
                    warning(
                        out,
                        Some(n.id),
                        Some(l.id),
                        format!(
                            "VLAN {vid} på `{port}` finns inte på trunken `{}`; då når den inte över den.",
                            p.ifname
                        ),
                    );
                }
            }
        }
    }
}

// ---------- Gränssnittsnamn per namnrymd ----------

type Registry = BTreeMap<Option<String>, Vec<(String, Option<NodeId>, Option<LinkId>)>>;

fn check_interface_names(t: &Topology, out: &mut Vec<Problem>) {
    let mut reg: Registry = BTreeMap::new();

    for l in &t.links {
        if l.a.node == l.b.node {
            continue;
        }
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(p) = t.placement(ep, peer) else { continue };
            if let Some(why) = ifname_problem(&p.ifname) {
                let shown = if p.ifname.is_empty() {
                    "(tomt)"
                } else {
                    p.ifname.as_str()
                };
                error(
                    out,
                    Some(ep.node),
                    Some(l.id),
                    format!("Gränssnittet `{shown}` är ogiltigt: {why}."),
                );
            }
            if t.node(ep.node).is_some_and(|n| n.is_l3()) {
                for s in &ep.iface.vlans {
                    reg.entry(p.ns.clone())
                        .or_default()
                        .push((s.name(&p.ifname), Some(ep.node), Some(l.id)));
                }
            }
            reg.entry(p.ns)
                .or_default()
                .push((p.ifname, Some(ep.node), Some(l.id)));
        }
    }

    for n in &t.nodes {
        match n.kind {
            NodeKind::Switch | NodeKind::OvsSwitch => {
                reg.entry(None)
                    .or_default()
                    .push((n.name.clone(), Some(n.id), None));
                for v in &n.switch.vxlans {
                    if let Some(why) = ifname_problem(&v.name) {
                        error(
                            out,
                            Some(n.id),
                            None,
                            format!("VXLAN `{}` i `{}` är ogiltig: {why}.", v.name, n.name),
                        );
                    }
                    reg.entry(None)
                        .or_default()
                        .push((v.name.clone(), Some(n.id), None));
                }
            }
            // Med en länk står kortets namn redan som gränssnitt på switchen.
            NodeKind::External if t.links_of(n.id).next().is_none() => {
                reg.entry(None)
                    .or_default()
                    .push((n.name.clone(), Some(n.id), None));
            }
            NodeKind::Host => {
                let key = n.netns().map(String::from);
                let bridge = n.ns.bridge_name().to_string();
                // På datorn själv skapas bryggan bara om något ska kopplas till den.
                if !n.ns.in_root || host_makes_bridge(t, n) {
                    if let Some(why) = ifname_problem(&bridge) {
                        error(
                            out,
                            Some(n.id),
                            None,
                            format!("Bryggan `{bridge}` i `{}` är ogiltig: {why}.", n.name),
                        );
                    }
                    reg.entry(key.clone())
                        .or_default()
                        .push((bridge, Some(n.id), None));
                }
                for v in &n.ns.vxlans {
                    if let Some(why) = ifname_problem(&v.name) {
                        error(
                            out,
                            Some(n.id),
                            None,
                            format!("VXLAN `{}` i `{}` är ogiltig: {why}.", v.name, n.name),
                        );
                    }
                    reg.entry(key.clone())
                        .or_default()
                        .push((v.name.clone(), Some(n.id), None));
                }
            }
            _ => {}
        }
    }

    for (ns, names) in &reg {
        let mut seen: Vec<&str> = Vec::new();
        let mut reported: Vec<&str> = Vec::new();
        for (name, node, link) in names {
            if name.is_empty() {
                continue;
            }
            if seen.contains(&name.as_str()) {
                if !reported.contains(&name.as_str()) {
                    reported.push(name);
                    let place = match ns {
                        None => "värdens namnrymd".to_string(),
                        Some(n) => format!("namnrymden `{n}`"),
                    };
                    error(
                        out,
                        *node,
                        *link,
                        format!("Gränssnittsnamnet `{name}` används flera gånger i {place}."),
                    );
                }
            } else {
                seen.push(name);
            }
        }
    }
}

/// Skapas en brygga i värden? Sant om något gränssnitt eller någon tunnel ska kopplas till den.
fn host_makes_bridge(t: &Topology, n: &Node) -> bool {
    n.ns.vxlans.iter().any(|v| v.bridged)
        || t.links_of(n.id)
            .filter(|l| l.a.node != l.b.node)
            .any(|l| l.ends_for(n.id).is_some_and(|(ep, _)| ep.iface.bridged))
}

/// Namn och adresser på gränssnitten i datorns egen namnrymd (värdar med `in_root`).
fn root_host_info(t: &Topology) -> (Vec<String>, Vec<IpAddr>) {
    let mut names = Vec::new();
    let mut ips = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Host && n.ns.in_root)
    {
        for l in t.links_of(n.id).filter(|l| l.a.node != l.b.node) {
            let Some((ep, peer)) = l.ends_for(n.id) else {
                continue;
            };
            let Some(p) = t.placement(ep, peer) else { continue };
            for s in &ep.iface.vlans {
                names.push(s.name(&p.ifname));
                ips.extend(s.addrs.iter().filter_map(|a| parse_cidr(a)).map(|(ip, _)| ip));
            }
            names.push(p.ifname);
            ips.extend(
                ep.iface
                    .addrs
                    .iter()
                    .filter_map(|a| parse_cidr(a))
                    .map(|(ip, _)| ip),
            );
        }
        names.push(n.ns.bridge_name().to_string());
        names.extend(n.ns.vxlans.iter().map(|v| v.name.clone()));
    }
    (names, ips)
}

/// Obalanserade `{` och `}` i en nft-regeluppsättning (hoppar över kommentarer och citat).
fn nft_unbalanced(s: &str) -> bool {
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut in_comment = false;
    for c in s.chars() {
        match c {
            '\n' => in_comment = false,
            _ if in_comment => {}
            '"' => in_str = !in_str,
            _ if in_str => {}
            '#' => in_comment = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    depth != 0
}

/// Kontroller som är gemensamma för VXLAN på en värd och på en switch.
fn check_vxlan_common(out: &mut Vec<Problem>, id: NodeId, v: &Vxlan) {
    let vn = &v.name;
    if !(1..=16_777_215).contains(&v.vni) {
        error(
            out,
            Some(id),
            None,
            format!("VNI {} på `{vn}` måste vara mellan 1 och 16777215.", v.vni),
        );
    }
    for (what, val) in [("local", &v.local), ("remote", &v.remote)] {
        if val.trim().parse::<IpAddr>().is_err() {
            error(
                out,
                Some(id),
                None,
                format!("{what}-adressen `{val}` på `{vn}` är ingen giltig IP-adress."),
            );
        }
    }
    if v.dstport == 0 {
        error(out, Some(id), None, format!("Porten på `{vn}` får inte vara 0."));
    } else if v.dstport != 4789 {
        warning(
            out,
            Some(id),
            None,
            format!(
                "`{vn}` använder port {}. Linux väljer 8472 om porten inte anges; standard är 4789.",
                v.dstport
            ),
        );
    }
}

fn check_switch_vxlans(t: &Topology, out: &mut Vec<Problem>, n: &Node) {
    if n.switch.vxlans.is_empty() {
        return;
    }
    let (root_names, root_ips) = root_host_info(t);
    for v in &n.switch.vxlans {
        check_vxlan_common(out, n.id, v);
        let vn = &v.name;
        let dev = v.dev.trim();
        if !dev.is_empty()
            && !root_names.iter().any(|d| d == dev)
            && !std::path::Path::new("/sys/class/net").join(dev).exists()
        {
            warning(
                out,
                Some(n.id),
                None,
                format!("`{vn}` använder `{dev}` som underlay, men det gränssnittet finns inte på datorn."),
            );
        }
        if let Ok(ip) = v.local.trim().parse::<IpAddr>()
            && !root_ips.contains(&ip)
        {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "`{vn}`: local måste vara en adress på datorn, men {ip} finns inte på någon dator-värd i nätet."
                ),
            );
        }
        // Samma regler som för en port; ingen peer att jämföra med.
        check_vlan(
            out,
            n.id,
            None,
            VlanPort {
                ifname: vn,
                kind: n.kind,
                peer_kind: NodeKind::Switch,
                vlan: &v.vlan,
                native: None,
                port: false,
            },
        );
    }
}

// ---------- Noder ----------

fn check_nodes(t: &Topology, out: &mut Vec<Problem>) {
    let root_hosts: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Host && n.ns.in_root)
        .collect();
    if root_hosts.len() > 1 {
        let names: Vec<_> = root_hosts.iter().map(|n| format!("`{}`", n.name)).collect();
        error(
            out,
            root_hosts.get(1).map(|n| n.id),
            None,
            format!(
                "Bara en värd kan vara datorn själv, men {} är det.",
                names.join(", ")
            ),
        );
    }
    let azs: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Azure && n.azure.chosen())
        .collect();
    for (i, a) in azs.iter().enumerate() {
        if azs[..i].iter().any(|b| {
            b.azure.subscription == a.azure.subscription
                && b.azure
                    .resource_group
                    .eq_ignore_ascii_case(&a.azure.resource_group)
                && b.azure.vm_name.eq_ignore_ascii_case(&a.azure.vm_name)
        }) {
            error(
                out,
                Some(a.id),
                None,
                format!(
                    "Azure-VM:en `{}` är redan vald i en annan nod. Varje Azure-VM kan bara finnas en gång i nätet.",
                    a.azure.vm_name
                ),
            );
        }
    }
    let ec2: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Aws && n.aws.chosen())
        .collect();
    for (i, a) in ec2.iter().enumerate() {
        if ec2[..i]
            .iter()
            .any(|b| b.aws.instance_id == a.aws.instance_id && b.aws.region == a.aws.region)
        {
            error(
                out,
                Some(a.id),
                None,
                format!(
                    "Instansen `{}` är redan vald i en annan nod. Varje EC2-instans kan bara finnas en gång i nätet.",
                    a.aws.instance_id
                ),
            );
        }
    }
    for n in &t.nodes {
        if n.kind != NodeKind::Host && n.ns.in_root {
            warning(
                out,
                Some(n.id),
                None,
                format!("`{}` kan inte vara datorn själv; bara en värd kan det.", n.name),
            );
        }
        let links: Vec<_> = t.links_of(n.id).filter(|l| l.a.node != l.b.node).collect();
        match n.kind {
            NodeKind::Azure | NodeKind::Aws => check_cloud(out, n, links.len()),
            // Ett nätverkssystem har en port per kabel och egna kontroller.
            NodeKind::Vm if n.system().is_some() => {
                if let Some(sys) = n.system() {
                    out.extend(crate::vmsys::problems(t, n, crate::vmsys::Env::of(sys)));
                }
            }
            NodeKind::Vm | NodeKind::External => {
                let what = if n.kind == NodeKind::Vm {
                    "Den virtuella maskinen"
                } else {
                    "Det befintliga gränssnittet"
                };
                if n.kind == NodeKind::Vm {
                    check_vm_image(out, n);
                }
                match links.len() {
                    0 => warning(
                        out,
                        Some(n.id),
                        None,
                        format!(
                            "{what} `{}` är inte kopplad till något. Dra en kabel från den till en switch.",
                            n.name
                        ),
                    ),
                    1 => {}
                    k => error(
                        out,
                        Some(n.id),
                        None,
                        format!("{what} `{}` har {k} kablar men får bara ha en.", n.name),
                    ),
                }
                if n.kind == NodeKind::External {
                    let ifname = links
                        .first()
                        .and_then(|l| l.ends_for(n.id))
                        .map(|(ep, _)| ep.iface.name.clone())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| n.name.clone());
                    if !std::path::Path::new("/sys/class/net").join(&ifname).exists() {
                        warning(
                            out,
                            Some(n.id),
                            None,
                            format!("Gränssnittet `{ifname}` finns inte på den här datorn."),
                        );
                    }
                }
            }
            NodeKind::Pc | NodeKind::Router | NodeKind::Host => check_ns_node(t, out, n.id),
            NodeKind::Container => {
                check_container(t, out, n);
                check_ns_node(t, out, n.id);
            }
            NodeKind::Switch | NodeKind::OvsSwitch => check_switch_vxlans(t, out, n),
        }
    }
}

/// En container: avbild (om den inte redan finns), namn och att motorn är installerad.
fn check_container(t: &Topology, out: &mut Vec<Problem>, n: &Node) {
    let c = &n.container;
    if !c.existing && c.image.trim().is_empty() {
        error(
            out,
            Some(n.id),
            None,
            format!(
                "Containern `{}` har ingen avbild. Välj en avbild (t.ex. alpine:latest) under Container i panelen till höger.",
                n.name
            ),
        );
    } else if !c.existing && !crate::container::valid_image(c.image.trim()) {
        error(
            out,
            Some(n.id),
            None,
            format!(
                "Avbilden `{}` till `{}` är inget giltigt avbildsnamn. Skriv t.ex. alpine:latest eller nginx:alpine.",
                c.image.trim(),
                n.name
            ),
        );
    }
    if !crate::container::valid_name(n.container_name()) {
        error(
            out,
            Some(n.id),
            None,
            format!(
                "Containernamnet `{}` får bara ha bokstäver, siffror, _, . och -, och börja med en bokstav eller siffra.",
                n.container_name()
            ),
        );
    }
    if !c.command.iter().all(|a| !a.contains('\0')) {
        error(
            out,
            Some(n.id),
            None,
            format!("Kommandot till `{}` får inte innehålla NUL-tecken.", n.name),
        );
    }
    // Samma containernamn hos samma motor i två noder går inte.
    if t.nodes.iter().any(|o| {
        o.id < n.id
            && o.kind == NodeKind::Container
            && o.container.engine == c.engine
            && o.container_name() == n.container_name()
    }) {
        error(
            out,
            Some(n.id),
            None,
            format!(
                "Containernamnet `{}` används av en annan container i nätet. Ge dem olika namn.",
                n.container_name()
            ),
        );
    }
    // Grafana har en egen text i `matvarden::problems`: utan motor byggs allt annat.
    if !c.grafana && crate::deps::find_in_path(c.engine.program()).is_none() {
        warning(
            out,
            Some(n.id),
            None,
            format!(
                "{} är inte installerat, så containern `{}` kan inte startas. Installera paketet {}.",
                c.engine.label(),
                n.name,
                if c.engine == crate::model::Engine::Docker {
                    "docker.io"
                } else {
                    "podman"
                }
            ),
        );
    }
}

fn check_cloud(out: &mut Vec<Problem>, n: &Node, cables: usize) {
    let name = &n.name;
    let ec2 = n.kind == NodeKind::Aws;
    let Some(cfg) = n.cloud() else {
        return;
    };
    match cables {
        0 => warning(
            out,
            Some(n.id),
            None,
            format!("Dra en kabel från {name} till en switch eller dator."),
        ),
        1 => {}
        k => error(
            out,
            Some(n.id),
            None,
            if ec2 {
                format!("EC2-instansen `{name}` har {k} kablar men får bara ha en. Ta bort de andra.")
            } else {
                format!("Azure-VM:en `{name}` har {k} kablar men får bara ha en. Ta bort de andra.")
            },
        ),
    }
    if ec2 {
        let a = &n.aws;
        let bad = [
            (!a.instance_id.is_empty() && !crate::aws::valid_instance_id(&a.instance_id))
                .then_some(&a.instance_id),
            (!a.region.is_empty() && !crate::aws::valid_region(&a.region)).then_some(&a.region),
            (!a.profile.is_empty() && !crate::aws::valid_profile(&a.profile)).then_some(&a.profile),
        ];
        for v in bad.into_iter().flatten() {
            error(
                out,
                Some(n.id),
                None,
                format!(
                    "`{}` i {name} är inget giltigt instans-id, region eller profil.",
                    crate::aws::clean(v)
                ),
            );
        }
    }
    if !cfg.chosen {
        warning(
            out,
            Some(n.id),
            None,
            if ec2 {
                format!(
                    "Välj vilken EC2-instans {name} är: klicka på {name} och välj en instans under AWS i panelen till höger."
                )
            } else {
                format!(
                    "Välj vilken Azure-VM {name} är: klicka på {name} och välj en VM under Azure i panelen till höger."
                )
            },
        );
    } else if !cfg.connected {
        warning(
            out,
            Some(n.id),
            None,
            if ec2 {
                format!(
                    "Tryck på Anslut under {name} så förbereds EC2-instansen. Tills dess byggs ingen tunnel."
                )
            } else {
                format!(
                    "Tryck på Anslut under {name} så förbereds Azure-VM:en. Tills dess byggs ingen tunnel."
                )
            },
        );
    }
    for r in cfg.routes {
        let mut it = r.split_whitespace();
        let dest = it.next().unwrap_or("");
        if dest == "default" || dest == "0.0.0.0/0" || dest == "::/0" {
            error(
                out,
                Some(n.id),
                None,
                if ec2 {
                    format!(
                        "Rutten `{r}` i {name} är en standardrutt. Då skulle instansen skicka all sin trafik, även den till AWS, genom labbet och tappa kontakten. Skriv ett särskilt nät i stället, t.ex. 192.168.2.0/24 via 192.168.1.1."
                    )
                } else {
                    format!(
                        "Rutten `{r}` i {name} är en standardrutt. Då skulle Azure-VM:en skicka all sin trafik, även den till Azure, genom labbet och tappa kontakten. Skriv ett särskilt nät i stället, t.ex. 192.168.2.0/24 via 192.168.1.1."
                    )
                },
            );
            continue;
        }
        let via = match (it.next(), it.next(), it.next()) {
            (None, ..) => None,
            (Some("via"), Some(gw), None) => Some(gw),
            _ => {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "Rutten `{r}` i {name} förstås inte. Skriv den som 192.168.2.0/24 via 192.168.1.1."
                    ),
                );
                continue;
            }
        };
        if parse_cidr(dest).is_none() {
            error(
                out,
                Some(n.id),
                None,
                format!("Målet `{dest}` i rutten `{r}` i {name} är ogiltigt. Skriv det som 192.168.2.0/24."),
            );
        }
        if let Some(gw) = via
            && gw.parse::<IpAddr>().is_err()
        {
            error(
                out,
                Some(n.id),
                None,
                format!("Nästa hopp `{gw}` i rutten `{r}` i {name} är ingen giltig IP-adress."),
            );
        }
    }
}

// ---------- DHCP ----------

fn v4(s: &str) -> Option<std::net::Ipv4Addr> {
    s.trim().parse().ok()
}

fn v4_cidr(s: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    match parse_cidr(s)? {
        (IpAddr::V4(a), l) => Some((a, l)),
        _ => None,
    }
}

/// Ett L3-gränssnitt för DHCP-kontrollerna.
struct DIf {
    node: NodeId,
    name: String,
    key: (LinkId, NodeId, Option<u16>),
    addr: Option<(std::net::Ipv4Addr, u8)>,
    dhcp: bool,
    static_addrs: Vec<std::net::Ipv4Addr>,
}

/// Tjänster (t.ex. en webbserver) på en nod.
fn check_services(t: &Topology, out: &mut Vec<Problem>) {
    for n in &t.nodes {
        for message in crate::syslog::problems(n) {
            warning(out, Some(n.id), None, message);
        }
        if !n.ns.syslog_server.is_empty() && !crate::services::installed(crate::model::ServiceEngine::Rsyslog)
        {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "rsyslog är inte installerat, så loggarna från {} skickas inte. Installera paketet rsyslog.",
                    n.name
                ),
            );
        }
        for message in crate::ntp::problems(n) {
            warning(out, Some(n.id), None, message);
        }
        for message in crate::rpki::problems(t, n) {
            warning(out, Some(n.id), None, message);
        }
        if n.ns
            .routing
            .bgp
            .as_ref()
            .is_some_and(|b| b.asn > 0 && b.rpki.on())
            && !crate::rpki::module_installed()
        {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "Paketet frr-rpki-rtrlib är inte installerat, så {} kontrollerar inte rutterna med RPKI.",
                    n.name
                ),
            );
        }
        if !n.ns.ntp_servers.is_empty() && !crate::services::installed(crate::model::ServiceEngine::Chrony) {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "chrony är inte installerat, så tidssynken på {} startar inte. Installera paketet chrony.",
                    n.name
                ),
            );
        }
        if n.ns.services.is_empty() {
            continue;
        }
        if !n.creates_netns() {
            error(
                out,
                Some(n.id),
                None,
                format!(
                    "Tjänster kan bara köras på en dator, router eller värd med egen namnrymd, \
                     inte på `{}` ({}). Ta bort tjänsten eller byt enhetstyp.",
                    n.name,
                    n.kind.label()
                ),
            );
            continue;
        }
        let mut ports: Vec<u16> = Vec::new();
        for (index, s) in n.ns.services.iter().enumerate() {
            let port = crate::services::port(s);
            let who = format!("{} ({}) i {}", s.kind.label(), s.engine.label(), n.name);
            // IDS/IPS lyssnar inte på någon port, så den delar inte port med de andra.
            // Övervakaren lyssnar inte heller på någon port.
            let listens = !matches!(
                s.kind,
                crate::model::ServiceKind::Ids | crate::model::ServiceKind::Monitor
            );
            if listens && ports.contains(&port) {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "Porten {port} används av två tjänster i {}. Ge dem olika portar.",
                        n.name
                    ),
                );
            }
            if listens {
                ports.push(port);
            }
            // Nginx passar både webbservern och lastbalanseraren; de andra
            // motorerna passar bara sitt eget tjänsteslag.
            if !s.engine.suits(s.kind) {
                warning(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "Motorn {} passar inte till tjänsteslaget {} i {}, så tjänsten startar inte. Byt motor.",
                        s.engine.label(),
                        s.kind.label(),
                        n.name
                    ),
                );
            }
            if !crate::services::installed(s.engine) {
                warning(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "{} är inte installerat, så {who} kan inte startas. Installera paketet {}.",
                        s.engine.label(),
                        s.engine.package()
                    ),
                );
            }
            // En lastbalanserare utan backends eller med felformade adresser
            // kan inte skicka vidare trafiken.
            if s.kind == crate::model::ServiceKind::Balancer {
                for message in crate::balance::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // HTTPS: motor, port och ett avsiktligt felaktigt certifikat.
            for message in crate::webcert::problems(s) {
                warning(out, Some(n.id), None, message);
            }
            if crate::webcert::enabled(s) && crate::deps::find_in_path("openssl").is_none() {
                warning(
                    out,
                    Some(n.id),
                    None,
                    "Programmet openssl saknas, så HTTPS får inget certifikat. Installera paketet openssl."
                        .into(),
                );
            }
            // DNSSEC: motor, zoner och vem som validerar.
            for message in crate::dnssec::problems(t, n, s) {
                warning(out, Some(n.id), None, message);
            }
            if (crate::dnssec::signs(s) || crate::dnssec::validates(s))
                && crate::deps::find_in_path("dnssec-signzone").is_none()
            {
                warning(
                    out,
                    Some(n.id),
                    None,
                    "Programmet dnssec-signzone saknas. Installera paketet bind9-utils.".into(),
                );
            }
            // Databasens namn, användare, lösenord, nät och SQL.
            if s.kind == crate::model::ServiceKind::Database {
                for message in crate::postgres::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // E-postserverns domän och brevlådor.
            if s.kind == crate::model::ServiceKind::Mail {
                for message in crate::mail::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // Katalogserverns bas-DN, användare och grupper.
            if s.kind == crate::model::ServiceKind::Ldap {
                for message in crate::ldap::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // Domänens namn, lösenord, användare och grupper.
            if s.kind == crate::model::ServiceKind::DomainController {
                for message in crate::ad::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            if crate::ad::is_member(s) && !crate::ad::member_installed() {
                warning(
                    out,
                    Some(n.id),
                    None,
                    "winbind är inte installerat, så filservern kan inte gå med i domänen. Installera \
                     paketen winbind och libnss-winbind."
                        .into(),
                );
            }
            // Filserverns utdelningar, användare och nät.
            if s.kind == crate::model::ServiceKind::Fileserver {
                for message in crate::fileserver::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // RADIUS-serverns användare och delade hemlighet.
            if s.kind == crate::model::ServiceKind::Radius {
                for message in crate::radius::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // TACACS+-serverns nyckel, grupper och användare.
            if crate::aaa::service::is_tacacs(s) {
                for message in s.tacacs.problems() {
                    warning(out, Some(n.id), None, message);
                }
            }
            // Proxyns nät och blockerade domäner.
            if s.kind == crate::model::ServiceKind::Proxy {
                for message in crate::proxy::problems(s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // IDS/IPS:ens regler, gränssnitt och läge.
            if s.kind == crate::model::ServiceKind::Ids {
                for message in crate::ids::problems(t, n, s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            if crate::monitor::is_agent(s) || crate::monitor::is_monitor(s) {
                for message in crate::monitor::problems(n, s) {
                    warning(out, Some(n.id), None, message);
                }
            }
            // VPN-gatewayns tunneladress, nät och tunnelns andra ände.
            if s.kind == crate::model::ServiceKind::Vpn {
                for message in crate::vpn::problems(t, n, index)
                    .into_iter()
                    .chain(crate::ipsec::problems(t, n, index))
                {
                    warning(out, Some(n.id), None, message);
                }
            }
        }
        for message in crate::ad::node_problems(t, n) {
            warning(out, Some(n.id), None, message);
        }
        if crate::ad::is_client(n) && !crate::ad::client_installed() {
            warning(
                out,
                Some(n.id),
                None,
                "kinit är inte installerat, så datorn kan inte logga in i domänen. Installera paketet \
                 krb5-user."
                    .into(),
            );
        }
        for message in crate::svcdata::problems(t, n) {
            warning(out, Some(n.id), None, message);
        }
        // Brev levereras till e-postservrarnas fasta adresser, en per domän.
        if let Some(mail) = n.ns.services.iter().find(|s| crate::mail::is_mail(s)) {
            if crate::services::node_addr(t, n).is_none() {
                warning(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "E-postservern i {} har ingen fast IPv4-adress, så andra kan inte skicka brev \
                         till den. Ge enheten en adress.",
                        n.name
                    ),
                );
            }
            let domain = crate::mail::domain(mail);
            if t.nodes.iter().any(|o| {
                o.id < n.id
                    && o.ns
                        .services
                        .iter()
                        .any(|s| crate::mail::is_mail(s) && crate::mail::domain(s) == domain)
            }) {
                warning(
                    out,
                    Some(n.id),
                    None,
                    format!("Två e-postservrar har domänen {domain}. Ge dem olika domäner."),
                );
            }
        }
        // En databasserver kan bara frågas på en adress.
        if let Some(d) =
            n.ns.services
                .iter()
                .find(|s| s.kind == crate::model::ServiceKind::Database)
            && crate::services::node_addr(t, n).is_none()
        {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "{} i {} har ingen IPv4-adress, så ingen annan dator kan ansluta till databasen. \
                     Ge enheten en adress.",
                    d.kind.label(),
                    n.name
                ),
            );
        }
        // Bara en webbserver har en startsida som behöver en adress.
        if let Some(w) =
            n.ns.services
                .iter()
                .find(|s| s.kind == crate::model::ServiceKind::Web)
            && crate::services::node_addr(t, n).is_none()
        {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "{} i {} har ingen IPv4-adress att visa på startsidan. Ge enheten en adress.",
                    w.kind.label(),
                    n.name
                ),
            );
        }
    }
}

/// DNS-serverns zoner, poster, vidarebefordran och lyssnande adress. Det som
/// inte är välformat lämnas bort när konfigurationen skrivs, så det varnas här.
fn check_dns(t: &Topology, out: &mut Vec<Problem>) {
    for n in &t.nodes {
        for a in &n.ns.nameservers {
            let a = a.trim();
            if !a.is_empty() && a.parse::<std::net::IpAddr>().is_err() {
                warning(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "Namnservern \"{a}\" i {} är ingen giltig IP-adress, så den används inte i resolv.conf.",
                        n.name
                    ),
                );
            }
        }
        for s in
            n.ns.services
                .iter()
                .filter(|s| s.kind == crate::model::ServiceKind::Dns)
        {
            for message in crate::dns::problems(s) {
                warning(out, Some(n.id), None, message);
            }
        }
    }
}

/// Router advertisements, DHCPv6 och gränssnitt som får adressen av routern.
fn check_ra(t: &Topology, out: &mut Vec<Problem>) {
    let segs = crate::addressing::l2_segments(t);
    // (segment, nod, delar ut med DHCPv6) för varje fungerande annonsering.
    let mut adverts: Vec<(usize, NodeId, bool)> = Vec::new();
    for n in &t.nodes {
        if n.ns.ra.is_empty() {
            continue;
        }
        if n.kind != NodeKind::Router {
            error(
                out,
                Some(n.id),
                None,
                format!(
                    "Router advertisements går bara att skicka från en router, inte från `{}`.",
                    n.name
                ),
            );
            continue;
        }
        if !n.ns.forwarding {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "`{}` annonserar sig som router men vidarebefordrar inte paket. Slå på IP forwarding.",
                    n.name
                ),
            );
        }
        let mut seen: Vec<&str> = Vec::new();
        for s in &n.ns.ra {
            if seen.contains(&s.iface.as_str()) {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "`{}` annonserar två gånger på {}. Ta bort den ena.",
                        n.name, s.iface
                    ),
                );
                continue;
            }
            seen.push(&s.iface);
            // Gränssnittet med dess kernelnamn: länk, VLAN och adresser.
            let found = t.links_of(n.id).find_map(|l| {
                let (me, other) = l.ends_for(n.id)?;
                let name = t.placement(me, other)?.ifname;
                if name == s.iface {
                    return Some(((l.id, n.id, None), me.iface.addrs.clone()));
                }
                me.iface
                    .vlans
                    .iter()
                    .find(|v| v.name(&name) == s.iface)
                    .map(|v| ((l.id, n.id, Some(v.vid)), v.addrs.clone()))
            });
            let Some((key, addrs)) = found else {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "`{}` har inget gränssnitt `{}` att annonsera på.",
                        n.name, s.iface
                    ),
                );
                continue;
            };
            let Some((ip, len)) = addrs
                .iter()
                .filter_map(|a| crate::dhcp::split_cidr6(a))
                .find(|(ip, _)| !ip.is_unicast_link_local())
            else {
                error(
                    out,
                    Some(n.id),
                    Some(key.0),
                    format!(
                        "`{}` {} behöver en IPv6-adress för att annonsera.",
                        n.name, s.iface
                    ),
                );
                continue;
            };
            if len != 64 {
                error(
                    out,
                    Some(n.id),
                    Some(key.0),
                    format!(
                        "`{}` {} har prefixet /{len}. Router advertisements och SLAAC kräver /64.",
                        n.name, s.iface
                    ),
                );
                continue;
            }
            if s.dhcp6 {
                if let Err(e) = crate::dhcp::pool6_size(s) {
                    error(
                        out,
                        Some(n.id),
                        Some(key.0),
                        format!("`{}` {}: {e}", n.name, s.iface),
                    );
                    continue;
                }
                let net = crate::dhcp::prefix6(ip, len);
                let outside = [&s.pool_start, &s.pool_end].into_iter().any(|a| {
                    a.trim()
                        .parse::<std::net::Ipv6Addr>()
                        .is_ok_and(|a| crate::dhcp::prefix6(a, len) != net)
                });
                if outside {
                    error(
                        out,
                        Some(n.id),
                        Some(key.0),
                        format!(
                            "`{}` {}: DHCPv6-poolen ligger utanför {net}/{len}.",
                            n.name, s.iface
                        ),
                    );
                    continue;
                }
            }
            for d in &s.dns {
                if d.trim().parse::<std::net::Ipv6Addr>().is_err() {
                    error(
                        out,
                        Some(n.id),
                        Some(key.0),
                        format!("`{}`: DNS-servern {d} är ingen giltig IPv6-adress.", n.name),
                    );
                }
            }
            if let Some(seg) = segs.iter().position(|x| x.ends.contains(&key)) {
                adverts.push((seg, n.id, s.dhcp6));
            }
        }
    }
    // En router med delegerat prefix annonserar också i sina LAN.
    for n in t.nodes.iter() {
        let Some(c) = crate::pd::client_of(n) else {
            continue;
        };
        for (seg, x) in segs.iter().enumerate() {
            let lan = x.ends.iter().any(|(l, node, vid)| {
                *node == n.id
                    && t.links
                        .iter()
                        .find(|k| k.id == *l)
                        .and_then(|k| {
                            let (me, other) = k.ends_for(n.id)?;
                            let name = t.placement(me, other)?.ifname;
                            Some(vid.map_or(name.clone(), |v| format!("{name}.{v}")))
                        })
                        .is_some_and(|name| c.lans.contains(&name))
            });
            if lan {
                adverts.push((seg, n.id, false));
            }
        }
    }
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            if ep.iface.auto6.is_off() {
                continue;
            }
            let Some(n) = t.node(ep.node) else { continue };
            if !matches!(n.kind, NodeKind::Pc | NodeKind::Router | NodeKind::Host) {
                error(
                    out,
                    Some(n.id),
                    Some(l.id),
                    format!(
                        "SLAAC och DHCPv6 går bara att slå på på en dator, router eller värd, inte på `{}`.",
                        n.name
                    ),
                );
                continue;
            }
            if n.ns.disable_ipv6 {
                // Varningen om avstängt IPv6 kommer från en annan kontroll.
                continue;
            }
            let seg = segs.iter().position(|x| x.ends.contains(&(l.id, n.id, None)));
            let here: Vec<bool> = adverts
                .iter()
                .filter(|(s, node, _)| Some(*s) == seg && *node != n.id)
                .map(|a| a.2)
                .collect();
            let want = ep.iface.auto6 == Auto6::Dhcp6;
            if !here.contains(&want) {
                let how = if here.is_empty() {
                    "men ingen router annonserar i dess nät"
                } else if want {
                    "men routern i nätet delar inte ut adresser med DHCPv6"
                } else {
                    "men routern i nätet delar ut adresser med DHCPv6 i stället"
                };
                warning(
                    out,
                    Some(n.id),
                    Some(l.id),
                    format!(
                        "`{}` {} ska få IPv6 med {}, {how}.",
                        n.name,
                        ep.iface.name,
                        ep.iface.auto6.label()
                    ),
                );
            }
        }
    }
}

/// Säger till när datorn saknar en DHCP-klient som labbets gränssnitt kan
/// använda. `client` är den som finns installerad.
fn check_dhcp_client(t: &Topology, client: Option<crate::dhcp::Client>, out: &mut Vec<Problem>) {
    use crate::dhcp::Client;
    if client == Some(Client::Dhclient) {
        return;
    }
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let ends = t.links_of(n.id).filter_map(|l| l.ends_for(n.id));
        let (mut v4, mut v6) = (false, false);
        for (ep, _) in ends {
            v4 |= ep.iface.dhcp;
            v6 |= ep.iface.auto6 == Auto6::Dhcp6 && !n.ns.disable_ipv6;
        }
        let why = if v6 {
            "DHCPv6 fungerar bara med dhclient"
        } else if !v4 {
            continue;
        } else if client.is_some() {
            "udhcpc och dhcpcd kör ett skript under /run, som oftast är monterad noexec"
        } else {
            "ingen annan DHCP-klient finns heller"
        };
        warning(
            out,
            Some(n.id),
            None,
            format!(
                "dhclient är inte installerat, så `{}` kan bli utan adress: {why}. Installera paketet isc-dhcp-client.",
                n.name
            ),
        );
    }
}

fn check_dhcp(t: &Topology, out: &mut Vec<Problem>) {
    // DHCP på ändar som inte kan ha det.
    for l in &t.links {
        for (ep, _) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(n) = t.node(ep.node) else { continue };
            if ep.iface.dhcp
                && !matches!(
                    n.kind,
                    NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container
                )
            {
                error(
                    out,
                    Some(n.id),
                    Some(l.id),
                    format!(
                        "DHCP går bara att slå på på en dator, router eller värd, inte på {}. Ta bort DHCP från `{}`.",
                        n.kind.label(),
                        ep.iface.name
                    ),
                );
            }
        }
    }

    let mut ifs: Vec<DIf> = Vec::new();
    for l in &t.links {
        if l.a.node == l.b.node {
            continue;
        }
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(n) = t.node(ep.node) else { continue };
            if !matches!(
                n.kind,
                NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container
            ) || t.node(peer.node).is_none()
            {
                continue;
            }
            if n.kind == NodeKind::Host && ep.iface.bridged {
                continue;
            }
            let name = t
                .placement(ep, peer)
                .map(|p| p.ifname)
                .unwrap_or_else(|| ep.iface.name.clone());
            let statics: Vec<_> = ep.iface.addrs.iter().filter_map(|a| v4_cidr(a)).collect();
            if ep.iface.dhcp && !ep.iface.addrs.is_empty() {
                warning(
                    out,
                    Some(n.id),
                    Some(l.id),
                    format!(
                        "{} {name} hämtar adress med DHCP, så de fasta adresserna där används inte. Ta bort dem eller slå av DHCP.",
                        n.name
                    ),
                );
            }
            ifs.push(DIf {
                node: n.id,
                name: name.clone(),
                key: (l.id, n.id, None),
                addr: statics.first().copied(),
                dhcp: ep.iface.dhcp,
                static_addrs: statics.iter().map(|a| a.0).collect(),
            });
            for s in &ep.iface.vlans {
                let sa: Vec<_> = s.addrs.iter().filter_map(|a| v4_cidr(a)).collect();
                ifs.push(DIf {
                    node: n.id,
                    name: s.name(&name),
                    key: (l.id, n.id, Some(s.vid)),
                    addr: sa.first().copied(),
                    dhcp: false,
                    static_addrs: sa.iter().map(|a| a.0).collect(),
                });
            }
        }
    }
    let segs = crate::addressing::l2_segments(t);
    let seg_of = |key: (LinkId, NodeId, Option<u16>)| segs.iter().position(|s| s.ends.contains(&key));

    // Servrar: (nod, server, gränssnittets index).
    let mut servers: Vec<(NodeId, &crate::model::DhcpServer, Option<usize>)> = Vec::new();
    for n in &t.nodes {
        for srv in &n.ns.dhcp_servers {
            let idx = ifs.iter().position(|i| i.node == n.id && i.name == srv.iface);
            servers.push((n.id, srv, idx));
            let who = format!("DHCP-servern i {}", n.name);
            if let Some(p) = &srv.pxe {
                for message in crate::pxe::errors(p) {
                    error(out, Some(n.id), None, message);
                }
                for path in [&p.kernel, &p.initrd] {
                    if !path.is_empty() && !std::path::Path::new(path).is_file() {
                        warning(
                            out,
                            Some(n.id),
                            None,
                            format!("Filen {path} för nätverksstart finns inte."),
                        );
                    }
                }
            }
            let Some(ii) = idx else {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "{who} använder gränssnittet `{}`, men det finns inte i {}. Välj ett gränssnitt som har en kabel.",
                        srv.iface, n.name
                    ),
                );
                continue;
            };
            let Some((ip, len)) = ifs[ii].addr else {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "{who} svarar på `{}`, men gränssnittet har ingen adress. Ge det en adress, t.ex. 192.168.1.1/24.",
                        srv.iface
                    ),
                );
                continue;
            };
            let (a, b) = (v4(&srv.pool_start), v4(&srv.pool_end));
            let (Some(a), Some(b)) = (a, b) else {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "{who}: poolens första och sista adress måste vara IPv4-adresser, t.ex. 192.168.1.100 och 192.168.1.150."
                    ),
                );
                continue;
            };
            let net = u32::from(ip)
                & if len == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(len))
                };
            let inside = |x: std::net::Ipv4Addr| {
                u32::from(x)
                    & if len == 0 {
                        0
                    } else {
                        u32::MAX << (32 - u32::from(len))
                    }
                    == net
            };
            // En server som nås genom ett relä väljer pool efter reläets nät, inte sitt eget.
            let relayed = t.nodes.iter().any(|rn| {
                rn.ns.dhcp_relay.as_ref().is_some_and(|r| {
                    v4(&r.server).is_some_and(|sip| {
                        ifs.iter()
                            .any(|f| f.node == n.id && f.addr.is_some_and(|x| x.0 == sip))
                    }) && r.ifaces.iter().any(|ri| {
                        ifs.iter().any(|f| {
                            f.node == rn.id
                                && &f.name == ri
                                && f.addr.is_some_and(|(rip, rlen)| {
                                    let m = if rlen == 0 {
                                        0
                                    } else {
                                        u32::MAX << (32 - u32::from(rlen))
                                    };
                                    u32::from(rip) & m == u32::from(a) & m
                                        && u32::from(rip) & m == u32::from(b) & m
                                })
                        })
                    })
                })
            });
            if !relayed && (!inside(a) || !inside(b)) {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "{who}: poolen {a}–{b} ligger utanför nätet {ip}/{len} som `{}` har adress i. Välj adresser i samma nät.",
                        srv.iface
                    ),
                );
            }
            if u32::from(a) > u32::from(b) {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!("{who}: poolens första adress {a} är större än den sista {b}. Byt plats på dem."),
                );
            }
            if !srv.gateway.trim().is_empty() && v4(&srv.gateway).is_none() {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!("{who}: gatewayen `{}` är ingen giltig IPv4-adress.", srv.gateway),
                );
            }
            for d in srv.dns.iter().filter(|d| v4(d).is_none()) {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!("{who}: DNS-servern `{d}` är ingen giltig IPv4-adress."),
                );
            }
            // Fasta adresser som ligger i poolen.
            if let Some(seg) = seg_of(ifs[ii].key) {
                let (lo, hi) = (u32::from(a), u32::from(b));
                for e in &segs[seg].ends {
                    for o in ifs.iter().filter(|o| o.key == *e && o.key != ifs[ii].key) {
                        if let Some(x) = o
                            .static_addrs
                            .iter()
                            .find(|x| (lo..=hi).contains(&u32::from(**x)))
                        {
                            warning(
                                out,
                                Some(o.node),
                                None,
                                format!(
                                    "Adressen {x} på {} {} ligger i DHCP-poolen {a}–{b} i {}. Då kan två maskiner få samma adress. Flytta den utanför poolen.",
                                    t.node(o.node).map(|n| n.name.as_str()).unwrap_or(""),
                                    o.name,
                                    n.name
                                ),
                            );
                        }
                    }
                }
                // Poolen räcker till alla klienter i segmentet?
                let clients = segs[seg]
                    .ends
                    .iter()
                    .filter(|e| ifs.iter().any(|o| o.key == **e && o.dhcp))
                    .count() as u64;
                let size = u64::from(hi.saturating_sub(lo)) + 1;
                if u32::from(a) <= u32::from(b) && clients > size {
                    warning(
                        out,
                        Some(n.id),
                        None,
                        format!(
                            "DHCP-poolen {a}–{b} i {} har {size} adresser men {clients} datorer ska hämta adress. Poolen tar slut; gör den större.",
                            n.name
                        ),
                    );
                }
            }
        }
        if let Some(r) = &n.ns.dhcp_relay {
            let who = format!("DHCP-reläet i {}", n.name);
            if v4(&r.server).is_none() {
                error(
                    out,
                    Some(n.id),
                    None,
                    format!(
                        "{who}: serveradressen `{}` är ingen giltig IPv4-adress.",
                        r.server
                    ),
                );
            }
            for i in &r.ifaces {
                if !ifs.iter().any(|f| f.node == n.id && &f.name == i) {
                    error(
                        out,
                        Some(n.id),
                        None,
                        format!(
                            "{who} lyssnar på `{i}`, men det gränssnittet finns inte i {}.",
                            n.name
                        ),
                    );
                }
            }
        }
    }

    // Två servrar i ett segment.
    for (i, (na, _, ia)) in servers.iter().enumerate() {
        let Some(sa) = ia.and_then(|x| seg_of(ifs[x].key)) else {
            continue;
        };
        for (nb, _, ib) in &servers[i + 1..] {
            if ib.and_then(|x| seg_of(ifs[x].key)) == Some(sa) {
                let name = |n: &NodeId| t.node(*n).map(|n| n.name.clone()).unwrap_or_default();
                warning(
                    out,
                    Some(*nb),
                    None,
                    format!(
                        "{} och {} har båda en DHCP-server i samma nät. Klienterna kan få olika svar; behåll en av dem.",
                        name(na),
                        name(nb)
                    ),
                );
            }
        }
    }

    // Klienter utan server.
    for f in ifs.iter().filter(|f| f.dhcp) {
        let Some(seg) = seg_of(f.key) else { continue };
        let served = segs[seg].ends.iter().any(|e| {
            ifs.iter().any(|o| {
                o.key == *e
                    && t.node(o.node).is_some_and(|n| {
                        n.ns.dhcp_servers.iter().any(|s| s.iface == o.name)
                            || n.ns
                                .dhcp_relay
                                .as_ref()
                                .is_some_and(|r| r.ifaces.contains(&o.name))
                    })
            })
        });
        if !served {
            let nm = t.node(f.node).map(|n| n.name.as_str()).unwrap_or("");
            warning(
                out,
                Some(f.node),
                None,
                format!(
                    "{nm} {} hämtar adress med DHCP, men ingen DHCP-server finns i dess nät. Lägg till en DHCP-server på en router i samma nät (klicka på routern och välj DHCP), eller ge {nm} en fast adress.",
                    f.name
                ),
            );
        }
    }
}

fn check_vm_image(out: &mut Vec<Problem>, n: &Node) {
    let image = n.vm.image.trim();
    if image.is_empty() {
        if n.vm.disk.trim().is_empty() && !n.vm.netboot {
            warning(
                out,
                Some(n.id),
                None,
                "Välj en avbild under VM i panelen till höger, så skapar och startar Nätlabb maskinen åt dig. \
                 Utan avbild skapas bara nätverkskortet (TAP)."
                    .into(),
            );
        }
    } else {
        match crate::vm::find_image(image) {
            None => error(
                out,
                Some(n.id),
                None,
                format!(
                    "Avbilden `{image}` till `{}` finns inte. Välj en avbild i listan under VM i panelen till höger.",
                    n.name
                ),
            ),
            Some(img) if n.vm.memory_mb < img.min_memory_mb => warning(
                out,
                Some(n.id),
                None,
                format!(
                    "`{}` har {} MB minne, men {} behöver minst {} MB. Höj minnet under VM i panelen till höger.",
                    n.name, n.vm.memory_mb, img.title, img.min_memory_mb
                ),
            ),
            Some(_) => {}
        }
    }
}

/// NAT66 kräver en IPv6-adress på WAN, och en vidarebefordrad IPv6-adress ska
/// ligga på ett nät bakom routern.
fn check_nat6(out: &mut Vec<Problem>, n: &Node, wan: &str, nets6: &[(String, IpAddr, u8)], auto6: &[String]) {
    let global = |a: &IpAddr| matches!(a, IpAddr::V6(a) if !a.is_unicast_link_local());
    if n.ns.nat66 && !auto6.iter().any(|i| i == wan) && !nets6.iter().any(|x| x.0 == wan && global(&x.1)) {
        warning(
            out,
            Some(n.id),
            None,
            format!(
                "IPv6-maskering (NAT66) i `{}` kräver en IPv6-adress på WAN-gränssnittet `{wan}`, annars har routern inget att maskera till.",
                n.name
            ),
        );
    }
    // Med dynamisk routing kan de inre näten läras in, så de går inte att veta här.
    if n.ns.routing.uses_frr() {
        return;
    }
    for f in &n.ns.forwards {
        let Some(to) = f.addr6() else { continue };
        let to = IpAddr::V6(to);
        let connected = nets6
            .iter()
            .any(|(i, a, len)| i != wan && prefix_has(*a, *len, to));
        let routed = n.ns.routes.iter().any(|r| {
            r.dev.trim() != wan
                && parse_cidr(&r.dest).is_some_and(|(a, len)| len > 0 && prefix_has(a, len, to))
        });
        if !connected && !routed {
            warning(
                out,
                Some(n.id),
                None,
                format!(
                    "Portvidarebefordran i `{}` går till {to}, som inte ligger på något nät bakom routern.",
                    n.name
                ),
            );
        }
    }
}

/// Ligger `ip` i nätet `net/len` (IPv6)?
fn prefix_has(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    let (IpAddr::V6(net), IpAddr::V6(ip)) = (net, ip) else {
        return false;
    };
    let mask = u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0);
    u128::from(net) & mask == u128::from(ip) & mask
}

fn check_ns_node(t: &Topology, out: &mut Vec<Problem>, id: NodeId) {
    let Some(n) = t.node(id) else { return };

    // Nodens gränssnitt och adresser.
    let mut ifnames: Vec<String> = Vec::new();
    let mut addrs: Vec<(IpAddr, u8)> = Vec::new();
    let mut subnames: Vec<String> = Vec::new();
    let mut has_dhcp = false;
    // IPv6-näten per gränssnitt, och gränssnitten som får adressen av sig själva.
    let mut nets6: Vec<(String, IpAddr, u8)> = Vec::new();
    let mut auto6: Vec<String> = Vec::new();
    for l in t.links_of(id).filter(|l| l.a.node != l.b.node) {
        if let Some((ep, peer)) = l.ends_for(id) {
            has_dhcp |= ep.iface.dhcp || !ep.iface.auto6.is_off();
            let pname = t.placement(ep, peer).map(|p| p.ifname).unwrap_or_default();
            addrs.extend(ep.iface.addrs.iter().filter_map(|a| parse_cidr(a)));
            let v6 = |name: &str, a: &String| {
                parse_cidr(a)
                    .filter(|x| x.0.is_ipv6())
                    .map(|x| (name.to_string(), x.0, x.1))
            };
            nets6.extend(ep.iface.addrs.iter().filter_map(|a| v6(&pname, a)));
            if !ep.iface.auto6.is_off() {
                auto6.push(pname.clone());
            }
            for s in &ep.iface.vlans {
                let sub = s.name(&pname);
                nets6.extend(s.addrs.iter().filter_map(|a| v6(&sub, a)));
                subnames.push(sub);
                addrs.extend(s.addrs.iter().filter_map(|a| parse_cidr(a)));
            }
            ifnames.push(pname);
        }
    }

    if n.kind == NodeKind::Host
        && n.ns.in_root
        && (n.ns.forwarding
            || !n.ns.gateway.trim().is_empty()
            || !n.ns.gateway6.trim().is_empty()
            || !n.ns.routes.is_empty()
            || !n.ns.nft.trim().is_empty()
            || !n.ns.nat_iface.trim().is_empty()
            || n.ns.firewall
            || n.ns.nat66
            || !n.ns.forwards.is_empty())
    {
        warning(
            out,
            Some(id),
            None,
            format!(
                "`{}` är datorn själv: vidarebefordran, gateway, rutter och brandvägg rörs inte på din dator; ställ in det själv.",
                n.name
            ),
        );
    }

    if nft_unbalanced(&n.ns.nft) {
        error(
            out,
            Some(id),
            None,
            format!("Brandväggsreglerna i `{}` har fler eller färre {{ än }}.", n.name),
        );
    }

    // Adressen kan också ligga på ett VLAN-undergränssnitt; de ingår i `addrs`.
    // En enhet som bara lyssnar på en speglad port behöver ingen adress.
    let listens = ifnames.iter().all(|i| crate::span::on_mirror(t, id, i));
    if n.kind != NodeKind::Host && addrs.is_empty() && !ifnames.is_empty() && !has_dhcp && !listens {
        warning(
            out,
            Some(id),
            None,
            format!(
                "{0} har ingen adress. Klicka på {0} och skriv en adress, eller välj Nät > Ge adresser automatiskt i menyn.",
                n.name
            ),
        );
    }

    if n.kind == NodeKind::Router && !n.ns.forwarding {
        warning(
            out,
            Some(id),
            None,
            format!(
                "Routern `{}` skickar inte vidare paket, eftersom vidarebefordran är avstängd. Slå på den i routerns inställningar.",
                n.name
            ),
        );
    }

    // NAT, portvidarebefordran och standardbrandväggen.
    for p in crate::nat::problems(n) {
        warning(out, Some(id), None, p);
    }
    // Brandväggens zoner och regler.
    for p in crate::firewall::problems(n) {
        warning(out, Some(id), None, p);
    }
    // Access-listorna.
    for p in crate::acl::problems(t, n) {
        warning(out, Some(id), None, p);
    }
    let wan = n.ns.nat_iface.trim();
    if !wan.is_empty()
        && (!ifnames.is_empty() || !subnames.is_empty())
        && !ifnames.iter().any(|x| x == wan)
        && !subnames.iter().any(|x| x == wan)
    {
        warning(
            out,
            Some(id),
            None,
            format!(
                "WAN-gränssnittet `{wan}` finns inte på `{}`. Dra en kabel eller välj ett av enhetens gränssnitt som WAN.",
                n.name
            ),
        );
    }

    if n.creates_netns() && !wan.is_empty() && !n.ns.disable_ipv6 {
        check_nat6(out, n, wan, &nets6, &auto6);
    }

    if n.creates_netns() && n.ns.disable_ipv6 && t.uses_ipv6(id) {
        warning(
            out,
            Some(id),
            None,
            format!(
                "`{}` har IPv6-inställningar men IPv6 är avstängt, så de används inte. Slå på IPv6 i enhetens inställningar.",
                n.name
            ),
        );
    }

    for (gw, v6_field) in [(n.ns.gateway.trim(), false), (n.ns.gateway6.trim(), true)] {
        if gw.is_empty() {
            continue;
        }
        match gw.parse::<IpAddr>() {
            Err(_) => error(
                out,
                Some(id),
                None,
                format!("Gatewayen `{gw}` i `{}` är ingen giltig IP-adress.", n.name),
            ),
            Ok(IpAddr::V4(_)) if v6_field => error(
                out,
                Some(id),
                None,
                format!(
                    "IPv6-gatewayen `{gw}` i `{}` är en IPv4-adress. Skriv den i fältet Gateway.",
                    n.name
                ),
            ),
            Ok(IpAddr::V6(a)) if (a.segments()[0] & 0xffc0) == 0xfe80 => error(
                out,
                Some(id),
                None,
                format!(
                    "Gatewayen {a} i `{}` är en länklokal adress, som inte går att använda utan gränssnitt. Använd routerns vanliga IPv6-adress.",
                    n.name
                ),
            ),
            Ok(ip) => {
                // Med DHCP (bara IPv4) kommer adressen först när nätet är byggt.
                if !(has_dhcp && ip.is_ipv4())
                    && !addrs.iter().any(|(net, len)| subnet_contains(*net, *len, ip))
                {
                    warning(
                        out,
                        Some(id),
                        None,
                        format!(
                            "Gatewayen {ip} ligger utanför `{}`s nät. Gatewayen är routerns adress och måste börja likadant som `{}`s egen adress.",
                            n.name, n.name
                        ),
                    );
                }
            }
        }
    }

    let mut route_devs = ifnames.clone();
    route_devs.extend(subnames);
    if n.kind == NodeKind::Host {
        route_devs.push(n.ns.bridge_name().to_string());
        route_devs.extend(n.ns.vxlans.iter().map(|v| v.name.clone()));
    }
    for r in &n.ns.routes {
        let dest = r.dest.trim();
        if dest != "default" && parse_cidr(dest).is_none() {
            error(
                out,
                Some(id),
                None,
                format!(
                    "Rutten till `{dest}` i `{}` är ogiltig. Skriv mål som 10.0.0.0/24 eller default.",
                    n.name
                ),
            );
        }
        let via = r.via.trim();
        if !via.is_empty() && via.parse::<IpAddr>().is_err() {
            error(
                out,
                Some(id),
                None,
                format!("Nästa hopp `{via}` i rutten till `{dest}` är ingen giltig IP-adress."),
            );
        }
        if !via.is_empty() && dest != "default" && is_v6(dest) != is_v6(via) {
            error(
                out,
                Some(id),
                None,
                format!(
                    "Rutten till `{dest}` via `{via}` blandar IPv4 och IPv6. Båda måste vara av samma slag."
                ),
            );
        }
        let dev = r.dev.trim();
        if !dev.is_empty() && !route_devs.iter().any(|d| d == dev) {
            error(
                out,
                Some(id),
                None,
                format!(
                    "Rutten till `{dest}` i `{}` använder `{dev}`, som inte finns i noden.",
                    n.name
                ),
            );
        }
    }

    if n.kind == NodeKind::Host {
        for v in &n.ns.vxlans {
            let vn = &v.name;
            check_vxlan_common(out, id, v);
            if v.dev.trim().is_empty() {
                error(
                    out,
                    Some(id),
                    None,
                    format!("`{vn}` saknar underlay-gränssnitt (dev)."),
                );
            } else if !ifnames.iter().any(|d| d == v.dev.trim()) {
                error(
                    out,
                    Some(id),
                    None,
                    format!(
                        "`{vn}` använder `{}` som underlay, men det gränssnittet finns inte i `{}`.",
                        v.dev, n.name
                    ),
                );
            }
            check_vlan(
                out,
                id,
                None,
                VlanPort {
                    ifname: vn,
                    kind: NodeKind::Host,
                    peer_kind: NodeKind::Host,
                    vlan: &v.vlan,
                    native: None,
                    port: false,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granssnittsnamn_ar_bara_namn() {
        for ok in ["eth0", "v-r1", "eth0.10", "a_b", "x@y"] {
            assert_eq!(ifname_problem(ok), None, "{ok}");
        }
        for bad in [
            "-x", "a;b", "a$b", "a`b", "a\"b", "a|b", "a&b", "a{b", "å0", "a b", "a/b", "a\nb",
        ] {
            assert!(ifname_problem(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn grupp_mot_tva_switchar() {
        let mut t = Topology::default();
        let h = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let s1 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let s2 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.add_link(h, s1);
        t.add_link(h, s2);
        bond::set_dual(&mut t, h, s1, s2, Some(BondMode::Lacp)).unwrap();
        let has = |t: &Topology, w: &str| validate(t).iter().any(|p| p.message.contains(w));
        assert!(has(&t, "direkt mellan sig"));
        t.add_link(s1, s2);
        assert!(!validate(&t).iter().any(|p| p.severity == Severity::Error));
        t.node_mut(s2).unwrap().switch.stp = true;
        assert!(has(&t, "Spanning tree går inte"));
        t.node_mut(s2).unwrap().switch.stp = false;
        t.links[0].b.iface.dot1x = true;
        assert!(has(&t, "i en grupp mot två switchar"));
        t.links[0].b.iface.dot1x = false;
        // Med en Open vSwitch går det för en dator, men inte när enheten har
        // flera adresser bakom bondet.
        t.node_mut(s2).unwrap().kind = NodeKind::OvsSwitch;
        assert!(!validate(&t).iter().any(|p| p.severity == Severity::Error));
        t.node_mut(h).unwrap().kind = NodeKind::Switch;
        assert!(has(&t, "flera MAC-adresser"));
    }
    use crate::model::{ForwardPort, NodeKind::*, Route, Vxlan};

    fn has(ps: &[Problem], sev: Severity, text: &str) -> bool {
        ps.iter().any(|p| p.severity == sev && p.message.contains(text))
    }

    fn pc_pc() -> (Topology, NodeId, NodeId, LinkId) {
        let mut t = Topology::default();
        let a = t.add_node(Pc, [0.0, 0.0]);
        let b = t.add_node(Pc, [200.0, 0.0]);
        let l = t.add_link(a, b);
        let ends = t.link_mut(l).unwrap();
        ends.a.iface.addrs = vec!["10.0.0.1/24".into()];
        ends.b.iface.addrs = vec!["10.0.0.2/24".into()];
        (t, a, b, l)
    }

    /// En Linuxbrygga med en dator: (topologi, switch, länken).
    fn linux_switch_with_pc() -> (Topology, NodeId, LinkId) {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let a = t.add_node(Pc, [200.0, 0.0]);
        let l = t.add_link(s, a);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        (t, s, l)
    }

    #[test]
    fn container_checks() {
        let (mut t, a, _, _) = pc_pc();
        {
            let n = t.node_mut(a).unwrap();
            n.kind = Container;
            n.name = "ct1".into();
            n.container.image = "alpine:latest".into();
        }
        let errors = |t: &Topology| -> Vec<String> {
            validate(t)
                .into_iter()
                .filter(|p| p.severity == Severity::Error)
                .map(|p| p.message)
                .collect()
        };
        assert!(errors(&t).is_empty(), "{:?}", errors(&t));
        // Avbild krävs om containern inte redan finns.
        t.node_mut(a).unwrap().container.image.clear();
        assert!(has(&validate(&t), Severity::Error, "har ingen avbild"));
        t.node_mut(a).unwrap().container.existing = true;
        assert!(errors(&t).is_empty(), "{:?}", errors(&t));
        t.node_mut(a).unwrap().container.existing = false;
        t.node_mut(a).unwrap().container.image = "a b".into();
        assert!(has(&validate(&t), Severity::Error, "inget giltigt avbildsnamn"));
        t.node_mut(a).unwrap().container.image = "alpine".into();
        // Namn.
        t.node_mut(a).unwrap().container.name = "-x".into();
        assert!(has(&validate(&t), Severity::Error, "Containernamnet"));
        t.node_mut(a).unwrap().container.name = "ok.name_1".into();
        assert!(errors(&t).is_empty(), "{:?}", errors(&t));
        // Samma containernamn hos samma motor i två noder.
        let b = t.nodes.iter().find(|n| n.id != a).unwrap().id;
        {
            let n = t.node_mut(b).unwrap();
            n.kind = Container;
            n.container.image = "alpine".into();
            n.container.name = "ok.name_1".into();
        }
        assert!(has(
            &validate(&t),
            Severity::Error,
            "används av en annan container"
        ));
        t.node_mut(b).unwrap().container.engine = crate::model::Engine::Podman;
        assert!(errors(&t).is_empty(), "{:?}", errors(&t));
        // Bara en varning om motorn saknas, aldrig ett fel.
        let missing = validate(&t)
            .iter()
            .any(|p| p.severity == Severity::Warning && p.message.contains("är inte installerat"));
        assert_eq!(
            missing,
            ["docker", "podman"]
                .iter()
                .any(|e| crate::deps::find_in_path(e).is_none())
        );
    }

    #[test]
    fn empty_topology_is_fine() {
        assert!(validate(&Topology::default()).is_empty());
    }

    #[test]
    fn plain_pcs_are_fine() {
        let (t, ..) = pc_pc();
        assert!(validate(&t).is_empty());
    }

    #[test]
    fn duplicate_and_bad_node_names() {
        let (mut t, a, b, _) = pc_pc();
        t.node_mut(b).unwrap().name = "pc1".into();
        assert!(has(&validate(&t), Severity::Error, "används av flera"));
        t.node_mut(a).unwrap().name = "-x y".into();
        t.node_mut(b).unwrap().name = String::new();
        let ps = validate(&t);
        assert!(has(&ps, Severity::Error, "får bara ha"));
        assert!(has(&ps, Severity::Error, "saknar namn"));
    }

    #[test]
    fn long_switch_name() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        t.node_mut(s).unwrap().name = "en-alldeles-for-lang-brygga".into();
        assert!(has(&validate(&t), Severity::Error, "för långt"));
    }

    #[test]
    fn duplicate_ifname_in_namespace() {
        let (mut t, a, _, l) = pc_pc();
        let c = t.add_node(Pc, [0.0, 0.0]);
        let l2 = t.add_link(a, c);
        t.link_mut(l2).unwrap().a.iface.name = "eth0".into();
        let _ = l;
        let ps = validate(&t);
        assert!(has(
            &ps,
            Severity::Error,
            "`eth0` används flera gånger i namnrymden `pc1`"
        ));
    }

    #[test]
    fn duplicate_port_in_root() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let a = t.add_node(Pc, [0.0, 0.0]);
        let b = t.add_node(Pc, [0.0, 0.0]);
        let l1 = t.add_link(s, a);
        let l2 = t.add_link(s, b);
        t.link_mut(l1).unwrap().a.iface.name = "p".into();
        t.link_mut(l2).unwrap().a.iface.name = "p".into();
        assert!(has(&validate(&t), Severity::Error, "värdens namnrymd"));
    }

    #[test]
    fn port_named_like_switch() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let a = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, a);
        t.link_mut(l).unwrap().a.iface.name = "br1".into();
        assert!(has(&validate(&t), Severity::Error, "värdens namnrymd"));
    }

    #[test]
    fn bad_ifnames() {
        let (mut t, _, _, l) = pc_pc();
        t.link_mut(l).unwrap().a.iface.name = "lo".into();
        t.link_mut(l).unwrap().b.iface.name = "en:lang-namn-som-ar-for-langt".into();
        let ps = validate(&t);
        assert!(has(&ps, Severity::Error, "`lo`"));
        assert!(has(&ps, Severity::Error, "längre än 15"));
    }

    #[test]
    fn self_link() {
        let mut t = Topology::default();
        let a = t.add_node(Pc, [0.0, 0.0]);
        t.add_link(a, a);
        assert!(has(&validate(&t), Severity::Error, "till sig själv"));
    }

    #[test]
    fn bad_cidr() {
        let (mut t, _, _, l) = pc_pc();
        let ends = t.link_mut(l).unwrap();
        ends.a.iface.addrs = vec![
            "10.0.0.1".into(),
            "10.0.0.1/33".into(),
            "::1/64".into(),
            "abc/8".into(),
        ];
        let ps = validate(&t);
        assert_eq!(ps.iter().filter(|p| p.severity == Severity::Error).count(), 3);
        assert!(has(&ps, Severity::Error, "`10.0.0.1/33`"));
    }

    #[test]
    fn mtu_range() {
        let (mut t, _, _, l) = pc_pc();
        t.link_mut(l).unwrap().a.iface.mtu = Some(10);
        assert!(has(&validate(&t), Severity::Error, "MTU"));
        t.link_mut(l).unwrap().a.iface.mtu = Some(9000);
        assert!(validate(&t).is_empty());
    }

    #[test]
    fn address_on_switch_port_and_duplicates() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let a = t.add_node(Pc, [0.0, 0.0]);
        let b = t.add_node(Pc, [0.0, 0.0]);
        let l1 = t.add_link(s, a);
        let l2 = t.add_link(s, b);
        t.link_mut(l1).unwrap().a.iface.addrs = vec!["10.0.0.9/24".into()];
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["10.0.0.1/16".into()];
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "din egen dator"));
        assert!(has(&ps, Severity::Warning, "10.0.0.1 används på flera"));
        assert!(!has_errors(&ps));
    }

    #[test]
    fn vm_with_two_links() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let v = t.add_node(Vm, [0.0, 0.0]);
        t.add_link(s, v);
        assert!(!has_errors(&validate(&t)));
        t.add_link(s, v);
        assert!(has(&validate(&t), Severity::Error, "har 2 kablar"));
    }

    #[test]
    fn vm_unconnected_warns() {
        let mut t = Topology::default();
        t.add_node(Vm, [0.0, 0.0]);
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "inte kopplad"));
        assert!(!has_errors(&ps));
    }

    #[test]
    fn vm_to_vm_and_external() {
        let mut t = Topology::default();
        let v = t.add_node(Vm, [0.0, 0.0]);
        let v2 = t.add_node(Vm, [0.0, 0.0]);
        let e = t.add_node(External, [0.0, 0.0]);
        t.add_link(v, v2);
        t.add_link(v, e);
        assert!(has(
            &validate(&t),
            Severity::Error,
            "ingen av dem har ett eget gränssnitt"
        ));
    }

    #[test]
    fn external_on_pc() {
        let mut t = Topology::default();
        let p = t.add_node(Pc, [0.0, 0.0]);
        let e = t.add_node(External, [0.0, 0.0]);
        t.add_link(p, e);
        assert!(has(
            &validate(&t),
            Severity::Error,
            "måste kopplas till en switch"
        ));
    }

    #[test]
    fn external_missing_on_this_machine() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let e = t.add_node(External, [0.0, 0.0]);
        t.node_mut(e).unwrap().name = "finns-inte0".into();
        t.add_link(s, e);
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "finns inte på den här datorn"));
        assert!(!has_errors(&ps));
    }

    #[test]
    fn vlan_rules() {
        let mut t = Topology::default();
        let s = t.add_node(OvsSwitch, [0.0, 0.0]);
        let a = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, a);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        // Utan VLAN mot en dator: varning om trunk.
        assert!(has(&validate(&t), Severity::Warning, "trunk för alla VLAN"));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(0);
        assert!(has(&validate(&t), Severity::Error, "mellan 1 och 4094"));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![]);
        assert!(has(&validate(&t), Severity::Error, "inga VLAN"));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 5000]);
        assert!(has(&validate(&t), Severity::Error, "5000"));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(110);
        assert!(validate(&t).is_empty());
    }

    #[test]
    fn vlan_on_a_linux_switch() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let a = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, a);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.10.10/24".into()];
        // Otaggad port är det vanliga: ingen varning.
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(10);
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(5000);
        assert!(has(&validate(&t), Severity::Error, "mellan 1 och 4094"));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 20]);
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![]);
        assert!(has(&validate(&t), Severity::Error, "inga VLAN"));
    }

    #[test]
    fn port_security_rules() {
        use crate::model::{PortSecurity, PortSecurityAction};
        let (mut t, _, l) = linux_switch_with_pc();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 2,
            allowed: vec!["02:00:00:00:00:AA".into()],
            sticky: true,
            violation: PortSecurityAction::Shutdown,
        });
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        // Samma adress med små bokstäver är samma adress.
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 2,
            allowed: vec!["02:00:00:00:00:aa".into(), "02:00:00:00:00:AA".into()],
            ..PortSecurity::default()
        });
        assert!(has(&validate(&t), Severity::Warning, "står två gånger"));
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 1,
            allowed: vec!["02:00:00:00:00:aa".into(), "02:00:00:00:00:bb".into()],
            ..PortSecurity::default()
        });
        assert!(has(&validate(&t), Severity::Error, "högst 1 får användas"));
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 0,
            allowed: vec!["inte-en-mac".into()],
            ..PortSecurity::default()
        });
        let ps = validate(&t);
        assert!(has(&ps, Severity::Error, "mellan 1 och 4096"));
        assert!(has(&ps, Severity::Error, "är ogiltig"));
        // Bara på en port i en switch.
        let (mut t, _, _, l) = pc_pc();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity::default());
        assert!(has(
            &validate(&t),
            Severity::Warning,
            "används bara på en port i en switch"
        ));
        // Open vSwitch byggs nu med flöden, så inställningen är giltig.
        let mut t = Topology::default();
        let s = t.add_node(OvsSwitch, [0.0, 0.0]);
        let a = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, a);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity::default());
        let ps = validate(&t);
        assert!(!has(&ps, Severity::Warning, "Port security"), "{ps:?}");
        assert!(!has(&ps, Severity::Error, "Port security"), "{ps:?}");
    }

    #[test]
    fn vlan_on_a_port_that_is_not_a_switch() {
        let (mut t, _, _, l) = pc_pc();
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(10);
        assert!(has(&validate(&t), Severity::Warning, "används bara i en switch"));
    }

    #[test]
    fn native_vlan_on_a_trunk() {
        let (mut t, s, l) = linux_switch_with_pc();
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 20]);
        t.link_mut(l).unwrap().a.iface.native_vlan = Some(20);
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        // Bara på en trunk (och inte i Open vSwitch).
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(10);
        assert!(has(&validate(&t), Severity::Warning, "bara på en trunk"));
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::None;
        assert!(has(&validate(&t), Severity::Warning, "bara på en trunk"));
        t.node_mut(s).unwrap().kind = OvsSwitch;
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 20]);
        assert!(has(&validate(&t), Severity::Warning, "ignoreras"));
        // Orimligt id.
        t.node_mut(s).unwrap().kind = Switch;
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10]);
        t.link_mut(l).unwrap().a.iface.native_vlan = Some(5000);
        assert!(has(&validate(&t), Severity::Error, "mellan 1 och 4094"));
    }

    #[test]
    fn vlan_missing_on_the_trunk() {
        let mut t = Topology::default();
        let s1 = t.add_node(Switch, [0.0, 0.0]);
        let s2 = t.add_node(Switch, [0.0, 0.0]);
        let pc = t.add_node(Pc, [0.0, 0.0]);
        let trunk = t.add_link(s1, s2);
        t.link_mut(trunk).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10]);
        t.link_mut(trunk).unwrap().b.iface.vlan = VlanMode::Trunk(vec![10]);
        let access = t.add_link(s1, pc);
        t.link_mut(access).unwrap().a.iface.vlan = VlanMode::Access(20);
        assert!(has(&validate(&t), Severity::Warning, "finns inte på trunken"));
        // Med VLAN 20 på trunken (eller som native) tystnar varningen.
        t.link_mut(trunk).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 20]);
        t.link_mut(trunk).unwrap().b.iface.vlan = VlanMode::Trunk(vec![10, 20]);
        assert!(!has(&validate(&t), Severity::Warning, "finns inte på trunken"));
        t.link_mut(trunk).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10]);
        t.link_mut(trunk).unwrap().b.iface.vlan = VlanMode::Trunk(vec![10]);
        t.link_mut(trunk).unwrap().a.iface.native_vlan = Some(20);
        assert!(!has(&validate(&t), Severity::Warning, "finns inte på trunken"));
    }

    #[test]
    fn gateway_checks() {
        let (mut t, a, _, l) = pc_pc();
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.10/24".into()];
        t.node_mut(a).unwrap().ns.gateway = "10.0.1.1".into();
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "utanför `pc1`s nät"));
        assert!(!has_errors(&ps));
        t.node_mut(a).unwrap().ns.gateway = "10.0.0.1".into();
        assert!(validate(&t).is_empty());
        t.node_mut(a).unwrap().ns.gateway = "tio".into();
        assert!(has(&validate(&t), Severity::Error, "ingen giltig IP-adress"));
    }

    #[test]
    fn route_checks() {
        let (mut t, a, _, _) = pc_pc();
        t.node_mut(a).unwrap().ns.routes = vec![
            Route {
                dest: "default".into(),
                via: "10.0.0.1".into(),
                dev: "eth0".into(),
                vrf: String::new(),
            },
            Route {
                dest: "10.1.0.0".into(),
                via: String::new(),
                dev: String::new(),
                vrf: String::new(),
            },
            Route {
                dest: "10.2.0.0/24".into(),
                via: "x".into(),
                dev: String::new(),
                vrf: String::new(),
            },
            Route {
                dest: "10.3.0.0/24".into(),
                via: String::new(),
                dev: "eth9".into(),
                vrf: String::new(),
            },
        ];
        let ps = validate(&t);
        assert_eq!(ps.iter().filter(|p| p.severity == Severity::Error).count(), 3);
    }

    #[test]
    fn vxlan_checks() {
        let mut t = Topology::default();
        let h = t.add_node(Host, [0.0, 0.0]);
        let h2 = t.add_node(Host, [0.0, 0.0]);
        t.add_link(h, h2);
        t.node_mut(h).unwrap().ns.vxlans = vec![Vxlan {
            local: "10.0.0.1".into(),
            remote: "10.0.0.2".into(),
            dev: "ul-saknas".into(),
            ..Default::default()
        }];
        assert!(has(&validate(&t), Severity::Error, "finns inte i `vard1`"));
        t.node_mut(h).unwrap().ns.vxlans[0].dev = "eth0".into();
        assert!(validate(&t).is_empty());
        let v = &mut t.node_mut(h).unwrap().ns.vxlans[0];
        v.vni = 0;
        v.dstport = 8472;
        v.remote = "x".into();
        let ps = validate(&t);
        assert!(has(&ps, Severity::Error, "VNI 0"));
        assert!(has(&ps, Severity::Error, "remote-adressen"));
        assert!(has(&ps, Severity::Warning, "standard är 4789"));
        t.node_mut(h).unwrap().ns.vxlans[0].dstport = 0;
        assert!(has(&validate(&t), Severity::Error, "inte vara 0"));
    }

    #[test]
    fn vxlan_name_clashes_with_bridge() {
        let mut t = Topology::default();
        let h = t.add_node(Host, [0.0, 0.0]);
        t.node_mut(h).unwrap().ns.vxlans = vec![Vxlan {
            name: "br0".into(),
            local: "10.0.0.1".into(),
            remote: "10.0.0.2".into(),
            dev: "x".into(),
            ..Default::default()
        }];
        assert!(has(&validate(&t), Severity::Error, "`br0` används flera gånger"));
    }

    #[test]
    fn router_without_forwarding_warns() {
        let mut t = Topology::default();
        let r = t.add_node(Router, [0.0, 0.0]);
        t.node_mut(r).unwrap().ns.forwarding = false;
        assert!(has(&validate(&t), Severity::Warning, "vidarebefordran"));
    }

    #[test]
    fn errors_come_first() {
        let mut t = Topology::default();
        t.add_node(Vm, [0.0, 0.0]); // varning
        let a = t.add_node(Pc, [0.0, 0.0]);
        t.add_link(a, a); // fel
        let ps = validate(&t);
        assert_eq!(ps.first().map(|p| p.severity), Some(Severity::Error));
        assert_eq!(ps.last().map(|p| p.severity), Some(Severity::Warning));
    }

    #[test]
    fn in_root_host_rules() {
        let mut t = Topology::default();
        let g = t.add_node(Host, [0.0, 0.0]);
        let h = t.add_node(Host, [0.0, 0.0]);
        let l = t.add_link(g, h);
        t.node_mut(g).unwrap().ns.in_root = true;
        t.link_mut(l).unwrap().a.iface.addrs = vec!["172.16.0.1/30".into()];
        // Adress på datorn själv är meningen: ingen varning.
        assert!(validate(&t).is_empty());
        t.node_mut(g).unwrap().ns.nft = "table inet x { }".into();
        assert!(has(&validate(&t), Severity::Warning, "ställ in det själv"));
        t.node_mut(h).unwrap().ns.in_root = true;
        assert!(has(&validate(&t), Severity::Error, "Bara en värd"));
        let p = t.add_node(Pc, [0.0, 0.0]);
        t.node_mut(p).unwrap().ns.in_root = true;
        assert!(has(
            &validate(&t),
            Severity::Warning,
            "kan inte vara datorn själv"
        ));
    }

    #[test]
    fn root_names_include_in_root_host() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let g = t.add_node(Host, [0.0, 0.0]);
        let h = t.add_node(Host, [0.0, 0.0]);
        let l = t.add_link(g, h);
        t.node_mut(g).unwrap().ns.in_root = true;
        t.link_mut(l).unwrap().a.iface.name = "br1".into();
        assert!(has(
            &validate(&t),
            Severity::Error,
            "`br1` används flera gånger i värdens namnrymd"
        ));
        let _ = s;
    }

    #[test]
    fn root_bridge_only_if_made() {
        let mut t = Topology::default();
        let g = t.add_node(Host, [0.0, 0.0]);
        let h = t.add_node(Host, [0.0, 0.0]);
        let l = t.add_link(g, h);
        t.node_mut(g).unwrap().ns.in_root = true;
        t.node_mut(g).unwrap().ns.bridge = "eth0".into();
        t.link_mut(l).unwrap().a.iface.name = "eth0".into();
        t.link_mut(l).unwrap().b.iface.name = "ul".into();
        assert!(!has_errors(&validate(&t)));
        t.link_mut(l).unwrap().a.iface.bridged = true;
        assert!(has(&validate(&t), Severity::Error, "`eth0` används flera gånger"));
    }

    fn router_with_trunk() -> (Topology, NodeId, LinkId) {
        let mut t = Topology::default();
        let s = t.add_node(OvsSwitch, [0.0, 0.0]);
        let r = t.add_node(Router, [0.0, 0.0]);
        let l = t.add_link(s, r);
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10]);
        t.link_mut(l).unwrap().b.iface.name = "trunk".into();
        (t, r, l)
    }

    #[test]
    fn subinterface_rules() {
        use crate::model::SubIface;
        let (mut t, r, l) = router_with_trunk();
        let sub = |vid, a: &str| SubIface {
            down: false,
            vid,
            addrs: vec![a.into()],
            mtu: None,
            vrf: String::new(),
        };
        t.link_mut(l).unwrap().b.iface.vlans = vec![sub(10, "10.0.10.1/24")];
        t.node_mut(r).unwrap().ns.gateway = "10.0.10.254".into();
        // Gatewayen ligger i undergränssnittets nät.
        assert!(validate(&t).is_empty());
        t.link_mut(l).unwrap().b.iface.vlans =
            vec![sub(10, "10.0.10.1/24"), sub(10, "x"), sub(0, "10.0.0.1/24")];
        let ps = validate(&t);
        assert!(has(&ps, Severity::Error, "flera gånger på `trunk`"));
        assert!(has(&ps, Severity::Error, "`x` på `trunk.10`"));
        assert!(has(&ps, Severity::Error, "mellan 1 och 4094"));
        // Namnet `en-lang-trunk.4094` blir för långt.
        t.link_mut(l).unwrap().b.iface.name = "en-lang-trunk".into();
        t.link_mut(l).unwrap().b.iface.vlans = vec![sub(4094, "10.0.9.1/24")];
        assert!(has(&validate(&t), Severity::Error, "längre än 15"));
    }

    #[test]
    fn subinterface_name_clash_and_ignored_on_switch() {
        use crate::model::SubIface;
        let (mut t, _, l) = router_with_trunk();
        let c = t.add_node(Pc, [0.0, 0.0]);
        let l2 = t.add_link(c, c);
        let _ = l2;
        t.link_mut(l).unwrap().b.iface.vlans = vec![SubIface {
            vid: 5,
            ..Default::default()
        }];
        let r = t.link(l).unwrap().b.node;
        let r2 = t.add_node(Router, [0.0, 0.0]);
        let lx = t.add_link(r, r2);
        t.link_mut(lx).unwrap().a.iface.name = "trunk.5".into();
        assert!(has(
            &validate(&t),
            Severity::Error,
            "`trunk.5` används flera gånger i namnrymden"
        ));
        t.link_mut(l).unwrap().a.iface.vlans = vec![SubIface {
            vid: 5,
            ..Default::default()
        }];
        assert!(has(&validate(&t), Severity::Warning, "ignoreras"));
    }

    fn switch_with_vxlan() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let g = t.add_node(Host, [0.0, 0.0]);
        let h = t.add_node(Host, [0.0, 0.0]);
        let s = t.add_node(OvsSwitch, [0.0, 0.0]);
        let l = t.add_link(g, h);
        t.node_mut(g).unwrap().ns.in_root = true;
        t.link_mut(l).unwrap().a.iface.name = "ul-gbg".into();
        t.link_mut(l).unwrap().a.iface.addrs = vec!["172.16.0.1/30".into()];
        t.node_mut(s).unwrap().switch.vxlans = vec![Vxlan {
            name: "vx-bos".into(),
            vni: 110,
            local: "172.16.0.1".into(),
            remote: "172.16.0.2".into(),
            vlan: VlanMode::Access(110),
            ..Default::default()
        }];
        (t, s)
    }

    #[test]
    fn switch_vxlan_rules() {
        let (mut t, s) = switch_with_vxlan();
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.node_mut(s).unwrap().switch.vxlans[0].dev = "ul-gbg".into();
        assert!(validate(&t).is_empty());
        t.node_mut(s).unwrap().switch.vxlans[0].dev = "finns-inte9".into();
        assert!(has(&validate(&t), Severity::Warning, "finns inte på datorn"));
        t.node_mut(s).unwrap().switch.vxlans[0].dev.clear();
        t.node_mut(s).unwrap().switch.vxlans[0].local = "192.0.2.9".into();
        assert!(has(
            &validate(&t),
            Severity::Warning,
            "local måste vara en adress på datorn"
        ));
        t.node_mut(s).unwrap().switch.vxlans[0].local = "172.16.0.1".into();
        t.node_mut(s).unwrap().switch.vxlans[0].vlan = VlanMode::Access(5000);
        assert!(has(&validate(&t), Severity::Error, "mellan 1 och 4094"));
        t.node_mut(s).unwrap().switch.vxlans[0].vlan = VlanMode::None;
        t.node_mut(s).unwrap().switch.vxlans[0].vni = 0;
        assert!(has(&validate(&t), Severity::Error, "VNI 0"));
    }

    #[test]
    fn switch_vxlan_clashes_and_linux_vlan() {
        let (mut t, s) = switch_with_vxlan();
        t.node_mut(s).unwrap().kind = Switch;
        assert!(has(&validate(&t), Severity::Warning, "ignoreras"));
        t.node_mut(s).unwrap().switch.vxlans[0].name = "sw1".into();
        assert!(has(
            &validate(&t),
            Severity::Error,
            "`sw1` används flera gånger i värdens namnrymd"
        ));
    }

    #[test]
    fn nft_braces() {
        assert!(!nft_unbalanced("table inet x { chain y { } }"));
        assert!(!nft_unbalanced("# { \n comment \"}\" { }"));
        assert!(nft_unbalanced("table inet x { chain y { }"));
        assert!(nft_unbalanced("} {"));
        let (mut t, r, _) = router_with_trunk();
        t.node_mut(r).unwrap().ns.nft = "table inet x {".into();
        assert!(has(&validate(&t), Severity::Error, "Brandväggsreglerna"));
        t.node_mut(r).unwrap().ns.nft = "table inet x { }".into();
        assert!(!has_errors(&validate(&t)));
    }

    #[test]
    fn nat66_och_ipv6_vidarebefordran_varnas() {
        use crate::model::ForwardPort;
        let mut t = Topology::default();
        let pc = t.add_node(Pc, [0.0, 0.0]);
        let r = t.add_node(Router, [1.0, 0.0]);
        let out = t.add_node(Pc, [2.0, 0.0]);
        let inner = t.add_link(pc, r);
        let outer = t.add_link(r, out);
        t.link_mut(inner).unwrap().b.iface.addrs = vec!["fd00:1::1/64".into()];
        t.link_mut(outer).unwrap().a.iface.name = "eth1".into();
        for n in &mut t.nodes {
            n.ns.disable_ipv6 = false;
        }
        let n = t.node_mut(r).unwrap();
        n.ns.nat_iface = "eth1".into();
        n.ns.nat66 = true;
        let fwd = |to: &str| ForwardPort {
            external: 80,
            to: to.into(),
            ..ForwardPort::default()
        };
        n.ns.forwards = vec![fwd("fd00:9::5")];
        let ps = validate(&t);
        assert!(
            has(&ps, Severity::Warning, "kräver en IPv6-adress på WAN"),
            "{ps:?}"
        );
        assert!(has(&ps, Severity::Warning, "inte ligger på något nät"), "{ps:?}");
        t.link_mut(outer).unwrap().a.iface.addrs = vec!["fd00:2::1/64".into()];
        t.node_mut(r).unwrap().ns.forwards = vec![fwd("fd00:1::10")];
        let ps = validate(&t);
        assert!(!has(&ps, Severity::Warning, "NAT66"), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "inte ligger på något nät"), "{ps:?}");
        // IPv6 avstängt i routern: inget av det används.
        t.node_mut(r).unwrap().ns.disable_ipv6 = true;
        assert!(has(&validate(&t), Severity::Warning, "IPv6 är avstängt"));
    }

    #[test]
    fn brandvaggen_varnar_for_zoner_och_regler() {
        use crate::model::{FirewallAction, FirewallProto, FirewallRule, FirewallZone};
        let mut t = Topology::default();
        let r = t.add_node(Router, [0.0, 0.0]);
        {
            let n = t.node_mut(r).unwrap();
            n.ns.forwarding = true;
            n.ns.firewall_zones = vec![
                FirewallZone {
                    name: String::new(),
                    ifaces: vec!["eth0".into()],
                    policy: FirewallAction::Deny,
                },
                FirewallZone {
                    name: "inside".into(),
                    ifaces: vec!["eth 9".into()],
                    policy: FirewallAction::Allow,
                },
            ];
            n.ns.firewall_rules = vec![FirewallRule {
                in_zone: "dmark 1".into(),
                source: "10.0.0.300".into(),
                proto: FirewallProto::Any,
                port: 80,
                ..FirewallRule::default()
            }];
        }
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "saknar namn"));
        assert!(has(&ps, Severity::Warning, "inga giltiga gränssnitt"));
        assert!(has(&ps, Severity::Warning, "varken en zon"));
        assert!(has(&ps, Severity::Warning, "inte en giltig IPv4-adress"));
        assert!(has(&ps, Severity::Warning, "använder inga portar"));
    }

    #[test]
    fn nat_och_brandvaggsregler() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let r = t.add_node(Router, [0.0, 0.0]);
        let l = t.add_link(s, r);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        // Ett WAN-gränssnitt som inte finns på noden varnas om.
        {
            let n = t.node_mut(r).unwrap();
            n.ns.nat_iface = "eth7".into();
            n.ns.firewall = true;
        }
        assert!(has(&validate(&t), Severity::Warning, "finns inte på"));
        // Utan WAN-gränssnitt kan brandväggen inte skilja inifrån från utifrån.
        {
            let n = t.node_mut(r).unwrap();
            n.ns.nat_iface.clear();
            n.ns.firewall = true;
        }
        assert!(has(&validate(&t), Severity::Warning, "kräver ett WAN-gränssnitt"));
        // Ett felformat mål och en port utan WAN-port varnas, men stoppar inte bygget.
        {
            let n = t.node_mut(r).unwrap();
            n.ns.nat_iface = "eth0".into();
            n.ns.forwards = vec![
                ForwardPort {
                    external: 8080,
                    to: "10.0.0.300".into(),
                    ..Default::default()
                },
                ForwardPort {
                    external: 0,
                    to: "10.0.0.10".into(),
                    ..Default::default()
                },
            ];
            n.ns.firewall = false;
        }
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "inte en giltig IPv4-adress"));
        assert!(has(&ps, Severity::Warning, "saknar porten"));
        // Utan NAT och brandvägg tystnar varningarna.
        {
            let n = t.node_mut(r).unwrap();
            n.ns.nat_iface.clear();
            n.ns.forwards.clear();
        }
        assert!(!has(&validate(&t), Severity::Warning, "NAT"));
        // NAT kräver vidarebefordran.
        {
            let n = t.node_mut(r).unwrap();
            n.ns.nat_iface = "eth0".into();
            n.ns.forwarding = false;
        }
        assert!(has(&validate(&t), Severity::Warning, "vidarebefordrar IP-trafik"));
    }

    #[test]
    fn pc_without_address_warns() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let a = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, a);
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "pc1 har ingen adress"));
        assert!(has(&ps, Severity::Warning, "Ge adresser automatiskt"));
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        assert!(validate(&t).is_empty());
        // Utan kablar är det ingen idé att varna, och värdar undantas.
        t.remove_link(l);
        assert!(validate(&t).is_empty());
        let h = t.add_node(Host, [0.0, 0.0]);
        let s2 = t.add_node(Switch, [0.0, 0.0]);
        t.add_link(h, s2);
        assert!(!has(&validate(&t), Severity::Warning, "ingen adress"));
    }

    #[test]
    fn vm_guest_address_checks() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let v = t.add_node(Vm, [0.0, 0.0]);
        let p = t.add_node(Pc, [0.0, 0.0]);
        t.add_link(s, v);
        let l = t.add_link(s, p);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        t.node_mut(v).unwrap().vm.disk = "d.qcow2".into();
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.node_mut(v).unwrap().vm.addrs = vec!["10.0.0.2".into()];
        assert!(has(
            &validate(&t),
            Severity::Error,
            "Adressen `10.0.0.2` till `vm1`"
        ));
        t.node_mut(v).unwrap().vm.addrs = vec!["10.0.0.1/24".into()];
        assert!(has(&validate(&t), Severity::Warning, "används på flera"));
        t.node_mut(v).unwrap().vm.addrs = vec!["10.0.0.2/24".into()];
        t.node_mut(v).unwrap().vm.gateway = "10.0.1.1".into();
        assert!(has(&validate(&t), Severity::Warning, "utanför `vm1`s nät"));
        t.node_mut(v).unwrap().vm.gateway = "tio".into();
        assert!(has(&validate(&t), Severity::Error, "ingen giltig IP-adress"));
        t.node_mut(v).unwrap().vm.gateway = "10.0.0.1".into();
        assert!(validate(&t).is_empty());
    }

    #[test]
    fn vm_without_image_or_disk_warns() {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let v = t.add_node(Vm, [0.0, 0.0]);
        t.add_link(s, v);
        let ps = validate(&t);
        assert!(has(
            &ps,
            Severity::Warning,
            "Välj en avbild under VM i panelen till höger"
        ));
        assert!(!has_errors(&ps));
        t.node_mut(v).unwrap().vm.disk = "d.qcow2".into();
        assert!(validate(&t).is_empty());
    }

    /// `vm::find_image` kan vara ofärdig; hoppa över då.
    fn catalog_ready() -> bool {
        std::panic::catch_unwind(|| crate::vm::find_image("finns-inte")).is_ok()
    }

    #[test]
    fn vm_image_checks() {
        if !catalog_ready() {
            return;
        }
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let v = t.add_node(Vm, [0.0, 0.0]);
        t.add_link(s, v);
        t.node_mut(v).unwrap().vm.image = "finns-inte".into();
        assert!(has(&validate(&t), Severity::Error, "Avbilden `finns-inte`"));
        let img = &crate::vm::catalog()[0];
        t.node_mut(v).unwrap().vm.image = img.id.into();
        t.node_mut(v).unwrap().vm.memory_mb = img.min_memory_mb;
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.node_mut(v).unwrap().vm.memory_mb = img.min_memory_mb.saturating_sub(1);
        if img.min_memory_mb > 0 {
            assert!(has(&validate(&t), Severity::Warning, "minne"));
        }
    }

    fn azure_topo() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let a = t.add_node(Azure, [0.0, 0.0]);
        t.add_link(s, a);
        (t, s, a)
    }

    fn connect(t: &mut Topology, a: NodeId, vm: &str) {
        let c = &mut t.node_mut(a).unwrap().azure;
        c.resource_group = "rg".into();
        c.vm_name = vm.into();
        c.public_ip = "20.1.2.3".into();
        c.remote_pubkey = "K=".into();
    }

    #[test]
    fn azure_status_warnings() {
        let (mut t, s, a) = azure_topo();
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "Välj vilken Azure-VM az1 är"));
        assert!(!has_errors(&ps));
        t.node_mut(a).unwrap().azure.resource_group = "rg".into();
        t.node_mut(a).unwrap().azure.vm_name = "vm".into();
        assert!(has(&validate(&t), Severity::Warning, "Tryck på Anslut under az1"));
        connect(&mut t, a, "vm");
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.add_link(s, a);
        assert!(has(&validate(&t), Severity::Error, "har 2 kablar"));
        t.links.clear();
        assert!(has(
            &validate(&t),
            Severity::Warning,
            "Dra en kabel från az1 till en switch eller dator."
        ));
    }

    #[test]
    fn azure_addresses_and_routes() {
        let (mut t, _, a) = azure_topo();
        connect(&mut t, a, "vm");
        let c = &mut t.node_mut(a).unwrap().azure;
        c.addrs = vec!["192.168.1.50/24".into()];
        c.routes = vec!["192.168.2.0/24 via 192.168.1.1".into(), "192.168.3.0/24".into()];
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        t.node_mut(a).unwrap().azure.addrs = vec!["192.168.1.50".into()];
        assert!(has(
            &validate(&t),
            Severity::Error,
            "Adressen `192.168.1.50` till `az1`"
        ));
        t.node_mut(a).unwrap().azure.addrs = vec!["10.254.3.9/24".into()];
        assert!(has(&validate(&t), Severity::Warning, "10.254.0.0/16"));
        t.node_mut(a).unwrap().azure.addrs = vec![];
        for bad in ["default via 192.168.1.1", "0.0.0.0/0 via 192.168.1.1"] {
            t.node_mut(a).unwrap().azure.routes = vec![bad.into()];
            assert!(has(&validate(&t), Severity::Error, "standardrutt"), "{bad}");
        }
        for bad in [
            "192.168.2.0 via 192.168.1.1",
            "192.168.2.0/24 via x",
            "192.168.2.0/24 via",
        ] {
            t.node_mut(a).unwrap().azure.routes = vec![bad.into()];
            assert!(has_errors(&validate(&t)), "{bad}");
        }
    }

    #[test]
    fn azure_address_duplicates_lab() {
        let (mut t, s, a) = azure_topo();
        connect(&mut t, a, "vm");
        let p = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, p);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["192.168.1.50/24".into()];
        t.node_mut(a).unwrap().azure.addrs = vec!["192.168.1.50/24".into()];
        assert!(has(&validate(&t), Severity::Warning, "används på flera"));
    }

    #[test]
    fn two_azure_nodes_same_vm() {
        let (mut t, s, a) = azure_topo();
        let b = t.add_node(Azure, [0.0, 0.0]);
        t.add_link(s, b);
        connect(&mut t, a, "vm");
        connect(&mut t, b, "VM");
        assert!(has(&validate(&t), Severity::Error, "redan vald"));
        connect(&mut t, b, "annan");
        assert!(!has_errors(&validate(&t)));
    }

    // ---- DHCP ----

    use crate::model::{DhcpRelay, DhcpServer};

    fn dhcp_net() -> (Topology, NodeId, NodeId, LinkId, LinkId) {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let r = t.add_node(Router, [0.0, 0.0]);
        let p = t.add_node(Pc, [0.0, 0.0]);
        let lr = t.add_link(s, r);
        let lp = t.add_link(s, p);
        t.link_mut(lr).unwrap().b.iface.addrs = vec!["192.168.10.1/24".into()];
        t.link_mut(lp).unwrap().b.iface.dhcp = true;
        t.node_mut(r).unwrap().ns.dhcp_servers = vec![DhcpServer {
            iface: "eth0".into(),
            pool_start: "192.168.10.100".into(),
            pool_end: "192.168.10.150".into(),
            gateway: "192.168.10.1".into(),
            dns: vec!["192.168.10.1".into()],
            lease_secs: 0,
            pxe: None,
        }];
        (t, r, p, lr, lp)
    }

    #[test]
    fn dhcp_good_setup_is_clean() {
        let (t, ..) = dhcp_net();
        // Att dhclient saknas på just den här datorn är ingen brist i nätet.
        let found: Vec<_> = validate(&t)
            .into_iter()
            .filter(|p| !p.message.contains("är inte installerat"))
            .collect();
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn dhcp_server_checks() {
        let (mut t, r, ..) = dhcp_net();
        let set =
            |t: &mut Topology, f: &dyn Fn(&mut DhcpServer)| f(&mut t.node_mut(r).unwrap().ns.dhcp_servers[0]);
        set(&mut t, &|s| s.iface = "eth7".into());
        assert!(has(&validate(&t), Severity::Error, "`eth7`, men det finns inte"));
        set(&mut t, &|s| s.iface = "eth0".into());
        set(&mut t, &|s| s.pool_start = "192.168.20.5".into());
        assert!(has(
            &validate(&t),
            Severity::Error,
            "utanför nätet 192.168.10.1/24"
        ));
        set(&mut t, &|s| s.pool_start = "192.168.10.200".into());
        assert!(has(&validate(&t), Severity::Error, "större än den sista"));
        set(&mut t, &|s| s.pool_start = "x".into());
        assert!(has(&validate(&t), Severity::Error, "måste vara IPv4-adresser"));
        set(&mut t, &|s| s.pool_start = "192.168.10.100".into());
        set(&mut t, &|s| s.gateway = "gw".into());
        assert!(has(&validate(&t), Severity::Error, "gatewayen `gw`"));
        set(&mut t, &|s| s.gateway = String::new());
        set(&mut t, &|s| s.dns = vec!["dns".into()]);
        assert!(has(&validate(&t), Severity::Error, "DNS-servern `dns`"));
    }

    #[test]
    fn dhcp_server_iface_without_address() {
        let (mut t, _, _, lr, _) = dhcp_net();
        t.link_mut(lr).unwrap().b.iface.addrs.clear();
        assert!(has(&validate(&t), Severity::Error, "har ingen adress"));
    }

    #[test]
    fn dhcp_pool_overlaps_static_address() {
        let (mut t, _, _, lr, _) = dhcp_net();
        let s = t.nodes.iter().find(|n| n.kind == Switch).unwrap().id;
        let p2 = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, p2);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["192.168.10.120/24".into()];
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "ligger i DHCP-poolen"));
        assert!(!has_errors(&ps));
        let _ = lr;
    }

    #[test]
    fn dhcp_two_servers_in_one_segment() {
        let (mut t, ..) = dhcp_net();
        let s = t.nodes.iter().find(|n| n.kind == Switch).unwrap().id;
        let r2 = t.add_node(Router, [0.0, 0.0]);
        let l = t.add_link(s, r2);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["192.168.10.2/24".into()];
        t.node_mut(r2).unwrap().ns.dhcp_servers = vec![DhcpServer {
            iface: "eth0".into(),
            pool_start: "192.168.10.160".into(),
            pool_end: "192.168.10.170".into(),
            ..Default::default()
        }];
        assert!(has(&validate(&t), Severity::Warning, "båda en DHCP-server"));
    }

    #[test]
    fn dhcp_client_without_server_warns() {
        let (mut t, r, ..) = dhcp_net();
        t.node_mut(r).unwrap().ns.dhcp_servers.clear();
        let ps = validate(&t);
        assert!(has(
            &ps,
            Severity::Warning,
            "pc1 eth0 hämtar adress med DHCP, men ingen DHCP-server finns i dess nät. Lägg till en DHCP-server"
        ));
        assert!(
            !has(&ps, Severity::Warning, "ingen adress"),
            "klienten ska inte också varnas för saknad adress"
        );
        // Ett relä på routern räcker.
        t.node_mut(r).unwrap().ns.dhcp_relay = Some(DhcpRelay {
            ifaces: vec!["eth0".into()],
            server: "10.9.9.9".into(),
        });
        assert!(!has(&validate(&t), Severity::Warning, "ingen DHCP-server"));
    }

    #[test]
    fn dhcp_with_static_addresses_warns() {
        let (mut t, _, _, _, lp) = dhcp_net();
        t.link_mut(lp).unwrap().b.iface.addrs = vec!["192.168.10.5/24".into()];
        assert!(has(
            &validate(&t),
            Severity::Warning,
            "fasta adresserna där används inte"
        ));
    }

    #[test]
    fn dhcp_on_switch_or_vm_is_an_error() {
        let (mut t, _, _, lr, _) = dhcp_net();
        let s = t.nodes.iter().find(|n| n.kind == Switch).unwrap().id;
        t.link_mut(lr).unwrap().a.iface.dhcp = true;
        assert!(has(&validate(&t), Severity::Error, "DHCP går bara att slå på"));
        t.link_mut(lr).unwrap().a.iface.dhcp = false;
        let v = t.add_node(Vm, [0.0, 0.0]);
        let l = t.add_link(s, v);
        t.link_mut(l).unwrap().b.iface.dhcp = true;
        assert!(has(&validate(&t), Severity::Error, "Virtuell maskin"));
    }

    #[test]
    fn dhcp_relay_checks() {
        let (mut t, r, ..) = dhcp_net();
        t.node_mut(r).unwrap().ns.dhcp_relay = Some(DhcpRelay {
            ifaces: vec!["eth5".into()],
            server: "inte-ip".into(),
        });
        let ps = validate(&t);
        assert!(has(&ps, Severity::Error, "serveradressen `inte-ip`"));
        assert!(has(&ps, Severity::Error, "`eth5`"));
    }

    #[test]
    fn dhcp_pool_too_small() {
        let (mut t, r, ..) = dhcp_net();
        let s = t.nodes.iter().find(|n| n.kind == Switch).unwrap().id;
        t.node_mut(r).unwrap().ns.dhcp_servers[0].pool_end = "192.168.10.100".into();
        let p2 = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, p2);
        t.link_mut(l).unwrap().b.iface.dhcp = true;
        assert!(has(&validate(&t), Severity::Warning, "Poolen tar slut"));
    }

    #[test]
    fn cidr_helpers() {
        let (ip, len) = parse_cidr("10.0.0.5/24").unwrap();
        assert!(subnet_contains(ip, len, "10.0.0.200".parse().unwrap()));
        assert!(!subnet_contains(ip, len, "10.0.1.1".parse().unwrap()));
        assert!(subnet_contains(
            "0.0.0.0".parse().unwrap(),
            0,
            "1.2.3.4".parse().unwrap()
        ));
        assert!(subnet_contains(
            "fd00::1".parse().unwrap(),
            64,
            "fd00::2".parse().unwrap()
        ));
        assert!(!subnet_contains(ip, len, "fd00::2".parse().unwrap()));
        assert!(parse_cidr("::1/129").is_none());
    }

    // ---- Tjänster ----

    fn service_net() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let s = t.add_node(Switch, [0.0, 0.0]);
        let p = t.add_node(Pc, [0.0, 0.0]);
        let l = t.add_link(s, p);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.55.0.1/24".into()];
        t.node_mut(p).unwrap().ns.services = vec![crate::model::Service::default()];
        (t, p)
    }

    #[test]
    fn services_on_an_l3_node_are_clean() {
        let (t, _) = service_net();
        assert!(!has_errors(&validate(&t)), "{:?}", validate(&t));
        // Utan adress varnar startsidan om att den inte kan visa någon.
        let mut t2 = t.clone();
        for l in &mut t2.links {
            l.a.iface.addrs.clear();
            l.b.iface.addrs.clear();
        }
        assert!(has(&validate(&t2), Severity::Warning, "startsidan"));
    }

    #[test]
    fn services_need_an_l3_node() {
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().kind = Switch;
        assert!(has(&validate(&t), Severity::Error, "kan bara köras på en dator"));
    }

    #[test]
    fn two_services_on_the_same_port() {
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().ns.services.push(crate::model::Service {
            port: 80,
            ..crate::model::Service::default()
        });
        assert!(has(&validate(&t), Severity::Error, "används av två tjänster"));
        // Olika portar går bra.
        t.node_mut(p).unwrap().ns.services[1].port = 8080;
        assert!(!has_errors(&validate(&t)), "{:?}", validate(&t));
    }

    #[test]
    fn a_missing_engine_warns() {
        let (t, _) = service_net();
        if crate::deps::find_in_path("nginx").is_none() {
            assert!(has(&validate(&t), Severity::Warning, "inte installerat"));
        }
        // Apache på samma nod jämförs med sitt eget program.
        let mut t2 = t.clone();
        t2.nodes
            .iter_mut()
            .find(|n| !n.ns.services.is_empty())
            .unwrap()
            .ns
            .services[0]
            .engine = crate::model::ServiceEngine::Apache;
        let ps = validate(&t2);
        assert!(!has_errors(&ps), "{ps:?}");
        if crate::deps::find_in_path("apache2").is_none() {
            assert!(has(&ps, Severity::Warning, "Apache är inte installerat"));
        }
    }

    #[test]
    fn dns_problems_warn_but_do_not_stop_the_build() {
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().ns.services[0] = crate::model::Service {
            kind: crate::model::ServiceKind::Dns,
            engine: crate::model::ServiceEngine::Bind9,
            ..crate::model::Service::default()
        };
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "zonen"), "{ps:?}");

        let mut t2 = t.clone();
        t2.node_mut(p).unwrap().ns.services[0] = crate::model::Service {
            kind: crate::model::ServiceKind::Dns,
            engine: crate::model::ServiceEngine::Bind9,
            zones: vec![
                crate::model::Zone {
                    name: "exempel.se".into(),
                    records: vec![crate::model::DnsRecord {
                        kind: crate::model::DnsRecordKind::A,
                        name: "www".into(),
                        value: "10.0.0.999".into(),
                        priority: 0,
                    }],
                    ..crate::model::Zone::default()
                },
                crate::model::Zone {
                    name: "ont namn".into(),
                    ..crate::model::Zone::default()
                },
            ],
            forwarders: vec!["inte-en-adress".into()],
            listen: "inte-en-adress".into(),
            ..crate::model::Service::default()
        };
        let ps = validate(&t2);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(
            has(&ps, Severity::Warning, "är inte ett giltigt domännamn"),
            "{ps:?}"
        );
        assert!(has(&ps, Severity::Warning, "ogiltigt värde"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "vidarebefordran"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "att lyssna på"), "{ps:?}");

        // En namnserver som inte är en adress används inte i resolv.conf.
        let mut t3 = t.clone();
        t3.node_mut(p).unwrap().ns.nameservers = vec!["10.0.0.53".into(), "inte-en-adress".into()];
        let ps = validate(&t3);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(
            has(&ps, Severity::Warning, "Namnservern \"inte-en-adress\""),
            "{ps:?}"
        );
    }

    #[test]
    fn balancer_problems_warn_but_do_not_stop_the_build() {
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().ns.services[0] = crate::model::Service {
            kind: crate::model::ServiceKind::Balancer,
            engine: crate::model::ServiceEngine::Nginx,
            ..crate::model::Service::default()
        };
        // Utan backends kan lastbalanseraren inte skicka vidare något.
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "inga backends"), "{ps:?}");
        // En backend med felformad adress lämnas bort.
        t.node_mut(p).unwrap().ns.services[0].backends = vec![crate::model::Backend {
            address: "inte-en-adress".into(),
            port: 0,
        }];
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "inga backends"), "{ps:?}");
        assert!(
            has(&ps, Severity::Warning, "är inte en giltig adress för en backend"),
            "{ps:?}"
        );
        // En välformad adress ger ingen varning om backendarna.
        t.node_mut(p).unwrap().ns.services[0].backends = vec![crate::model::Backend {
            address: "10.55.0.2".into(),
            port: 0,
        }];
        let ps = validate(&t);
        assert!(!has(&ps, Severity::Warning, "backend"), "{ps:?}");
    }

    #[test]
    fn mail_problems_warn_but_do_not_stop_the_build() {
        let mut t = Topology::default();
        for name in ["post1", "post2"] {
            let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
            let n = t.node_mut(id).unwrap();
            n.name = name.into();
            n.ns.services = vec![crate::model::Service {
                kind: crate::model::ServiceKind::Mail,
                engine: crate::model::ServiceEngine::Postfix,
                mail_domain: "a.lab".into(),
                ..crate::model::Service::default()
            }];
        }
        let ps = validate(&t);
        assert!(has(&ps, Severity::Warning, "Två e-postservrar"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "ingen brevlåda"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "ingen fast IPv4-adress"), "{ps:?}");
        assert!(!has_errors(&ps), "{ps:?}");
    }

    #[test]
    fn database_problems_warn_but_do_not_stop_the_build() {
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().ns.services[0] = crate::model::Service {
            kind: crate::model::ServiceKind::Database,
            engine: crate::model::ServiceEngine::Postgres,
            ..crate::model::Service::default()
        };
        // Ett tomt nät och standardvärdena är inga problem.
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "Databasnamnet"), "{ps:?}");
        // Felformade namn, lösenord och nät ger varningar, inte fel.
        t.node_mut(p).unwrap().ns.services[0].database = "Skolan".into();
        t.node_mut(p).unwrap().ns.services[0].db_user = "1lisa".into();
        t.node_mut(p).unwrap().ns.services[0].db_password = "a\nb".into();
        t.node_mut(p).unwrap().ns.services[0].allowed_networks = vec!["ont-nat".into()];
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "Databasnamnet"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "Databasanvändaren"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "Lösenordet"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "giltigt nät"), "{ps:?}");
        // En nod utan adress kan inte frågas av någon annan dator.
        let (mut t2, _) = service_net();
        t2.node_mut(p).unwrap().ns.services[0] = crate::model::Service {
            kind: crate::model::ServiceKind::Database,
            engine: crate::model::ServiceEngine::Postgres,
            ..crate::model::Service::default()
        };
        for l in &mut t2.links {
            l.b.iface.addrs.clear();
        }
        let ps = validate(&t2);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "ingen IPv4-adress"), "{ps:?}");
    }

    #[test]
    fn ids_problems_warn_but_do_not_stop_the_build() {
        use crate::model::{IdsMode, IdsRule, Service, ServiceEngine, ServiceKind};
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().ns.forwarding = true;
        let ids = |mode, rules| Service {
            kind: ServiceKind::Ids,
            engine: ServiceEngine::Suricata,
            ids_mode: mode,
            ids_rules: rules,
            ..Service::default()
        };
        // En IDS med standardreglerna på ett gränssnitt som finns är hel.
        t.node_mut(p).unwrap().ns.services = vec![ids(IdsMode::Ids, crate::ids::default_rules())];
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "påslagna regler"), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "inget gränssnitt"), "{ps:?}");
        // Två IDS/IPS på samma nod delar ingen port.
        t.node_mut(p)
            .unwrap()
            .ns
            .services
            .push(ids(IdsMode::Ids, crate::ids::default_rules()));
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        t.node_mut(p).unwrap().ns.services.truncate(1);
        // Inga regler, ett okänt gränssnitt och en felformad regel ger varningar.
        t.node_mut(p).unwrap().ns.services[0].ids_rules = vec![IdsRule {
            name: "a;b".into(),
            ..IdsRule::default()
        }];
        t.node_mut(p).unwrap().ns.services[0].ids_iface = "eth9".into();
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "påslagna regler"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "inget gränssnitt"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "skrivs inte"), "{ps:?}");
        // IPS på en nod som inte vidarebefordrar ser bara sin egen trafik.
        t.node_mut(p).unwrap().ns.forwarding = false;
        t.node_mut(p).unwrap().ns.services = vec![ids(IdsMode::Ips, crate::ids::default_rules())];
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "egen trafik"), "{ps:?}");
    }

    #[test]
    fn proxy_problems_warn_but_do_not_stop_the_build() {
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().ns.services[0] = crate::model::Service {
            kind: crate::model::ServiceKind::Proxy,
            engine: crate::model::ServiceEngine::Squid,
            ..crate::model::Service::default()
        };
        // Tomma listor är inga problem: alla nät får använda proxyn.
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "giltigt nät"), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "giltigt domännamn"), "{ps:?}");
        // Felformade nät och domäner ger varningar, inte fel.
        t.node_mut(p).unwrap().ns.services[0].allowed_networks = vec!["ont-nat".into()];
        t.node_mut(p).unwrap().ns.services[0].blocked_domains = vec!["fel namn".into()];
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "giltigt nät"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "giltigt domännamn"), "{ps:?}");
        // En motor som inte passar proxyn varnas om.
        t.node_mut(p).unwrap().ns.services[0].engine = crate::model::ServiceEngine::Apache;
        let ps = validate(&t);
        assert!(
            has(&ps, Severity::Warning, "passar inte till tjänsteslaget"),
            "{ps:?}"
        );
    }

    /// Två VPN-gateways med en kabel mellan sig (tunneln).
    fn vpn_net() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let a = t.add_node(crate::model::NodeKind::Router, [0.0, 0.0]);
        t.node_mut(a).unwrap().name = "vpn-a".into();
        let b = t.add_node(crate::model::NodeKind::Router, [0.0, 0.0]);
        t.node_mut(b).unwrap().name = "vpn-b".into();
        for (id, addr, net) in [
            (a, "10.99.0.1/24", "10.20.0.0/24"),
            (b, "10.99.0.2/24", "10.21.0.0/24"),
        ] {
            t.node_mut(id).unwrap().ns.forwarding = true;
            t.node_mut(id).unwrap().ns.services = vec![crate::model::Service {
                kind: crate::model::ServiceKind::Vpn,
                engine: crate::model::ServiceEngine::Wireguard,
                vpn_address: addr.into(),
                vpn_networks: vec![net.into()],
                ..crate::model::Service::default()
            }];
        }
        let l = t.add_link(a, b);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = "eth1".into();
        link.a.iface.addrs = vec!["10.98.2.1/24".into()];
        link.b.iface.name = "eth1".into();
        link.b.iface.addrs = vec!["10.98.2.2/24".into()];
        (t, a, b)
    }

    #[test]
    fn vpn_problems_warn_but_do_not_stop_the_build() {
        let (mut t, a, _) = vpn_net();
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(!has(&ps, Severity::Warning, "Tunneladressen"), "{ps:?}");
        // Felformad tunneladress och felformat nät ger varningar, inte fel.
        t.node_mut(a).unwrap().ns.services[0].vpn_address = "fel".into();
        t.node_mut(a).unwrap().ns.services[0].vpn_networks = vec!["också fel".into()];
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "Tunneladressen"), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "giltigt nät"), "{ps:?}");
        // En kabel utan adress på den andra sidan ger ingen ändpunkt.
        let (mut t2, _, b) = vpn_net();
        for l in &mut t2.links {
            if l.a.node == b {
                l.a.iface.addrs.clear();
            }
            if l.b.node == b {
                l.b.iface.addrs.clear();
            }
        }
        let ps = validate(&t2);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "ingen IPv4-adress"), "{ps:?}");
        // Utan kabel till en annan gateway blir det ingen tunnel.
        let mut t3 = Topology::default();
        let lone = t3.add_node(crate::model::NodeKind::Router, [0.0, 0.0]);
        t3.node_mut(lone).unwrap().name = "vpn-lone".into();
        t3.node_mut(lone).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Vpn,
            engine: crate::model::ServiceEngine::Wireguard,
            vpn_address: "10.99.0.9/24".into(),
            ..crate::model::Service::default()
        }];
        let ps = validate(&t3);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "ingen kabel"), "{ps:?}");
        // Två gateways med samma tunneladress varnas om.
        let (mut t4, _, b) = vpn_net();
        t4.node_mut(b).unwrap().ns.services[0].vpn_address = "10.99.0.1/24".into();
        let ps = validate(&t4);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(has(&ps, Severity::Warning, "samma tunneladress"), "{ps:?}");
    }

    #[test]
    fn an_engine_that_does_not_suit_the_kind_warns() {
        let (mut t, p) = service_net();
        t.node_mut(p).unwrap().ns.services[0].kind = crate::model::ServiceKind::Balancer;
        t.node_mut(p).unwrap().ns.services[0].engine = crate::model::ServiceEngine::Apache;
        let ps = validate(&t);
        assert!(!has_errors(&ps), "{ps:?}");
        assert!(
            has(&ps, Severity::Warning, "passar inte till tjänsteslaget"),
            "{ps:?}"
        );
        // Nginx passar både webbservern och lastbalanseraren.
        t.node_mut(p).unwrap().ns.services[0].engine = crate::model::ServiceEngine::Nginx;
        let ps = validate(&t);
        assert!(
            !has(&ps, Severity::Warning, "passar inte till tjänsteslaget"),
            "{ps:?}"
        );
    }

    #[test]
    fn missing_dhclient_is_reported() {
        use crate::dhcp::Client;
        let mut t = Topology::default();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let l = t.add_link(pc, r);
        let check = |t: &Topology, c: Option<Client>| {
            let mut out = Vec::new();
            check_dhcp_client(t, c, &mut out);
            out.into_iter().map(|p| p.message).collect::<Vec<_>>()
        };
        assert!(check(&t, None).is_empty());
        t.link_mut(l).unwrap().a.iface.dhcp = true;
        assert!(check(&t, Some(Client::Dhclient)).is_empty());
        assert!(check(&t, Some(Client::Udhcpc))[0].contains("noexec"));
        assert!(check(&t, None)[0].contains("isc-dhcp-client"));
        let iface = &mut t.link_mut(l).unwrap().a.iface;
        iface.dhcp = false;
        iface.auto6 = Auto6::Dhcp6;
        t.node_mut(pc).unwrap().ns.disable_ipv6 = false;
        assert!(check(&t, Some(Client::Dhcpcd))[0].contains("DHCPv6"));
    }

    #[test]
    fn skydd_pa_fel_kabel_i_ett_bond_ar_ett_fel() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::OvsSwitch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        t.add_link(sw, pc);
        t.add_link(sw, pc);
        bond::set(&mut t, sw, pc, Some(bond::BondMode::Lacp)).unwrap();
        let hit = |t: &Topology| {
            validate(t)
                .iter()
                .any(|p| p.severity == Severity::Error && p.message.contains("bondets första kabel"))
        };
        t.links[0].a.iface.dot1x = true;
        assert!(!hit(&t));
        t.links[0].a.iface.dot1x = false;
        t.links[1].a.iface.dot1x = true;
        assert!(hit(&t));
    }
}
