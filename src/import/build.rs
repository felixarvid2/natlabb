//! Gör ritningen av de inlästa enheterna: en nod per enhet (en L3-switch blir
//! en switch och en router), kablar ur det som går att veta, och sedan
//! inställningarna rad för rad genom samma kommandotolk som kommandoraden
//! ([`crate::ios`]). Det tolken säger nej till står i rapporten.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;

use super::device::{self, CIf};
use super::parse::{self, Block, Line, Parsed, canon};
use super::{Import, Report};
use crate::bond::{self, BondMode};
use crate::control;
use crate::ios::{Context, Mode, Reply, Session, vlan_list};
use crate::l3switch::fit;
use crate::model::{LinkId, MAX_IFNAME, NodeId, NodeKind, Topology};
use crate::vrrp::VrrpInstance;
use crate::{layout, validate};

pub(super) const MAX_IFACES: usize = 256;
const MAX_STUBS: usize = 60;
const MAX_LINKS: usize = 500;

mod apply;

struct Dev<'a> {
    src: &'a parse::Device,
    /// Junos och RouterOS: inställningarna som [`apply`] skriver in.
    neutral: Option<&'a device::Device>,
    name: String,
    ifs: Vec<CIf>,
    globals: Vec<&'a Block>,
    loopback: Option<Ipv4Addr>,
    switch: Option<NodeId>,
    router: Option<NodeId>,
    /// Är enheten ett Open vSwitch i Nätlabbs egen utskrift?
    ovs: bool,
}

impl Dev<'_> {
    fn find(&self, canon: &str) -> Option<usize> {
        self.ifs.iter().position(|i| i.canon == canon)
    }

    /// Gränssnittet med det namnet, också om inställningen inte nämner det.
    fn port(&mut self, canon: &str) -> Option<usize> {
        if let Some(i) = self.find(canon) {
            return Some(i);
        }
        if self.ifs.len() >= MAX_IFACES {
            return None;
        }
        self.ifs.push(CIf {
            canon: canon.to_string(),
            shown: canon.to_string(),
            ..Default::default()
        });
        Some(self.ifs.len() - 1)
    }

    fn global(&self, starts: &str) -> bool {
        self.globals.iter().any(|b| b.head.text.starts_with(starts))
    }

    fn children(&self, canon: &str) -> impl Iterator<Item = &CIf> {
        self.ifs.iter().filter(move |i| i.parent() == Some(canon))
    }
}

/// `adress mask` som adress och prefixlängd.
fn address(a: &str, mask: &str) -> Option<(Ipv4Addr, u8)> {
    let a: Ipv4Addr = a.parse().ok()?;
    let m = u32::from(mask.parse::<Ipv4Addr>().ok()?);
    (m.leading_ones() + m.trailing_zeros() == 32).then_some((a, m.leading_ones() as u8))
}

fn network(a: Ipv4Addr, len: u8) -> (u32, u8) {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    (u32::from(a) & mask, len)
}

/// Rader utan betydelse i Nätlabb. De räknas men listas inte.
fn meaningless(t: &str) -> bool {
    const PREFIX: [&str; 40] = [
        "version ",
        "service ",
        "no service ",
        "boot",
        "enable ",
        "no aaa ",
        "ip cef",
        "no ip cef",
        "ipv6 cef",
        "no ipv6 cef",
        "no ip domain",
        "ip domain",
        "ip http ",
        "no ip http ",
        "ip forward-protocol",
        "ip classless",
        "control-plane",
        "multilink ",
        "subscriber ",
        "platform ",
        "redundancy",
        "line ",
        "negotiation ",
        "duplex ",
        "speed ",
        "no ip redirects",
        "no ip proxy-arp",
        "no ip address",
        "cdp ",
        "no cdp ",
        "lldp ",
        "no lldp ",
        "exit-address-family",
        "no auto-summary",
        "no synchronization",
        "bgp log-neighbor-changes",
        "log-adjacency-changes",
        "memory-size ",
        "no shutdown",
        "switchport trunk encapsulation",
    ];
    PREFIX.iter().any(|p| t.starts_with(p))
}

/// Namn som går att ge en enhet: högst 15 tecken och bara a-z, 0-9, `-`, `_`.
fn clean_name(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| match c {
            'å' | 'ä' => 'a',
            'ö' => 'o',
            'Å' | 'Ä' => 'A',
            'Ö' => 'O',
            c if c.is_ascii_alphanumeric() || c == '-' || c == '_' => c,
            _ => '-',
        })
        .take(MAX_IFNAME)
        .collect();
    let out = out.trim_matches('-').to_string();
    if out.is_empty() { "enhet".into() } else { out }
}

/// Kort namn på en switchport: `gigabitethernet0/1` blir `g0-1`.
fn port_tag(canon: &str) -> String {
    let at = canon.find(|c: char| c.is_ascii_digit()).unwrap_or(0);
    let letter = canon.get(..1).unwrap_or("p");
    let number = canon.get(at..).unwrap_or("").replace(['/', ':'], "-");
    format!("-{letter}{number}")
}

/// Portarnas ordning: typ och sedan talen som tal.
fn order(canon: &str) -> (String, Vec<u32>) {
    let at = canon.find(|c: char| c.is_ascii_digit()).unwrap_or(canon.len());
    let (word, rest) = canon.split_at(at);
    let numbers = rest
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok())
        .collect();
    (word.to_string(), numbers)
}

struct Builder<'a> {
    t: Topology,
    devs: Vec<Dev<'a>>,
    report: Report,
    /// Alla upptagna namn på noder och switchportar.
    taken: HashSet<String>,
    stubs: HashMap<String, NodeId>,
    stub_count: usize,
    several_files: bool,
    exact: bool,
    kinds: std::collections::BTreeMap<String, NodeKind>,
}

type Port = (usize, usize);

impl<'a> Builder<'a> {
    fn unique(&mut self, base: &str) -> String {
        let mut name = base.to_string();
        let mut n = 2;
        while !self.taken.insert(name.to_ascii_lowercase()) {
            name = fit(base, &format!("-{n}"));
            n += 1;
        }
        name
    }

    fn skip(&mut self, dev: usize, no: usize, text: &str, why: &str) {
        let d = &self.devs[dev];
        if no == 0 && d.neutral.is_some() {
            let text: String = text.chars().take(100).collect();
            let quoted = if text.is_empty() {
                String::new()
            } else {
                format!("\"{text}\": ")
            };
            self.report.skip(format!("{}: {quoted}{why}", d.name));
            return;
        }
        let file = if self.several_files && d.src.file != d.name {
            format!("{} ", d.src.file)
        } else {
            String::new()
        };
        let text: String = text.chars().take(100).collect();
        self.report.skip(format!(
            "{} ({file}rad {no}): \"{text}\": {}",
            d.name,
            why.trim_start_matches("% ")
        ));
    }

    fn assume(&mut self, text: String) {
        self.report.assumed.push(text);
    }

    fn node_name(&self, id: NodeId) -> String {
        self.t.node(id).map(|n| n.name.clone()).unwrap_or_default()
    }

    fn add_node(&mut self, kind: NodeKind, name: &str) -> NodeId {
        let name = self.unique(name);
        let id = self.t.add_node(kind, [0.0, 0.0]);
        if let Some(n) = self.t.node_mut(id) {
            n.name = name;
        }
        id
    }

    /// En enhet ur Junos eller RouterOS.
    fn read_neutral(&mut self, n: &'a device::Device, ifs: Vec<CIf>) {
        self.report.ignored += n.ignored;
        self.devs.push(Dev {
            src: &n.src,
            neutral: Some(n),
            name: n.src.name.clone(),
            ifs,
            globals: Vec::new(),
            loopback: None,
            switch: None,
            router: None,
            ovs: false,
        });
    }

    /// Delar upp en enhets rader i gränssnitt och övrigt.
    fn read(&mut self, src: &'a parse::Device) {
        let mut d = Dev {
            src,
            neutral: None,
            name: src.name.clone(),
            ifs: Vec::new(),
            globals: Vec::new(),
            loopback: None,
            switch: None,
            router: None,
            ovs: false,
        };
        let dev = self.devs.len();
        let mut loopbacks = Vec::new();
        let mut blocks = Vec::new();
        for b in &src.blocks {
            match b.head.text.strip_prefix("interface ") {
                Some(name) => blocks.push((name.trim(), b)),
                None => d.globals.push(b),
            }
        }
        self.devs.push(d);
        for (name, b) in blocks {
            let Some(name_c) = canon(name) else {
                self.skip(dev, b.head.no, &b.head.text, "gränssnittstypen stöds inte");
                continue;
            };
            if name_c.starts_with("loopback") || name_c.starts_with("tunnel") {
                let ip = b.children.iter().find_map(|l| {
                    let w: Vec<&str> = l.text.split_whitespace().collect();
                    match w.as_slice() {
                        ["ip", "address", a, m, ..] => address(a, m),
                        _ => None,
                    }
                });
                if name_c.starts_with("loopback")
                    && let Some((a, _)) = ip
                {
                    loopbacks.push(a);
                }
                self.skip(
                    dev,
                    b.head.no,
                    &b.head.text,
                    "Nätlabb har inga loopback- eller tunnelgränssnitt",
                );
                continue;
            }
            let Some(at) = self.devs[dev].port(&name_c) else {
                self.skip(dev, b.head.no, &b.head.text, "för många gränssnitt");
                continue;
            };
            self.devs[dev].ifs[at].shown = name.to_string();
            self.devs[dev].ifs[at].no = b.head.no;
            for l in &b.children {
                self.read_line(dev, at, l);
            }
        }
        self.devs[dev].loopback = loopbacks.first().copied();
    }

    fn read_line(&mut self, dev: usize, at: usize, l: &Line) {
        let lower = l.text.to_ascii_lowercase();
        let w: Vec<&str> = lower.split_whitespace().collect();
        let vid = |s: &str| s.parse::<u16>().ok().filter(|v| (1..=4094).contains(v));
        let i = &mut self.devs[dev].ifs[at];
        let mut pass = false;
        let mut why = None;
        match w.as_slice() {
            ["description", ..] => {
                i.desc = l.text["description".len()..].trim().chars().take(80).collect();
            }
            ["ip", "address", "dhcp", ..] => i.dhcp = true,
            ["ip", "address", a, m, ..] => {
                i.ips.extend(address(a, m));
                pass = true;
            }
            ["no", "switchport"] => i.routed = true,
            ["switchport"] => i.switchport = true,
            ["switchport", "trunk", "encapsulation", ..] => {}
            ["switchport", rest @ ..] => {
                i.switchport = true;
                pass = true;
                match rest {
                    ["mode", "trunk"] => i.trunk = true,
                    ["mode", "access"] => i.explicit_access = true,
                    ["access", "vlan", v] => {
                        i.access = vid(v);
                        i.explicit_access = true;
                    }
                    ["trunk", "allowed", "vlan", "add", list] => {
                        i.allowed
                            .get_or_insert_default()
                            .extend(vlan_list(list).unwrap_or_default());
                    }
                    ["trunk", "allowed", "vlan", list] => i.allowed = vlan_list(list).ok(),
                    ["trunk", "native", ..] => i.native_line = true,
                    _ => {}
                }
            }
            ["shutdown"] => {
                i.shutdown = true;
                pass = true;
            }
            ["channel-group", n, rest @ ..] => {
                i.group = n.parse().ok().map(|n| (n, rest == ["mode", "on"]));
            }
            ["encapsulation", "dot1q", v, rest @ ..] => {
                i.encap = vid(v).map(|v| (v, rest == ["native"]));
            }
            ["ip", "nat", "inside" | "outside"] => i.nat = true,
            ["standby" | "vrrp", ..] | ["no", "vrrp", ..] => i.standby.push(l.clone()),
            _ if meaningless(&lower) => self.report.ignored += 1,
            ["ip", "ospf", "hello-interval", _] => i.lines.push(l.clone()),
            ["ip", "ospf", _, "area", _] => pass = true,
            ["ip", "ospf", "network", ..] => why = Some("nätverkstypen i OSPF går inte att välja"),
            _ => pass = true,
        }
        if pass {
            i.lines.push(l.clone());
        }
        if let Some(why) = why {
            self.skip(dev, l.no, &l.text, why);
        }
    }

    /// Kanalgruppens inställningar gäller dess portar.
    fn spread_channels(&mut self) {
        for d in &mut self.devs {
            let groups: Vec<usize> = (0..d.ifs.len())
                .filter(|&i| d.ifs[i].canon.starts_with("port-channel") && !d.ifs[i].canon.contains('.'))
                .collect();
            for g in groups {
                let Some(n) = d.ifs[g].number("port-channel") else {
                    continue;
                };
                let lines = d.ifs[g].lines.clone();
                let (wanted, untagged) = (d.ifs[g].wanted, d.ifs[g].native);
                // Junos och RouterOS beskriver kanalgruppen, inte portarna.
                let desc = if d.neutral.is_some() {
                    d.ifs[g].desc.clone()
                } else {
                    String::new()
                };
                let (ips, trunk, access, allowed, switchport, routed, explicit, native) = {
                    let p = &d.ifs[g];
                    (
                        p.ips.clone(),
                        p.trunk,
                        p.access,
                        p.allowed.clone(),
                        p.switchport,
                        p.routed,
                        p.explicit_access,
                        p.native_line,
                    )
                };
                let mut first = true;
                for m in d.ifs.iter_mut().filter(|i| i.group.is_some_and(|x| x.0 == n)) {
                    m.lines.extend(
                        lines
                            .iter()
                            .filter(|l| first || !l.text.starts_with("ip address"))
                            .cloned(),
                    );
                    if first {
                        m.ips.extend(ips.iter().copied());
                    }
                    m.trunk |= trunk;
                    m.access = m.access.or(access);
                    m.allowed = m.allowed.take().or_else(|| allowed.clone());
                    m.switchport |= switchport;
                    m.routed |= routed;
                    m.explicit_access |= explicit;
                    m.native_line |= native;
                    m.wanted |= wanted;
                    if m.desc.is_empty() {
                        m.desc.clone_from(&desc);
                    }
                    m.native = m.native.or(untagged);
                    first = false;
                }
            }
        }
    }

    /// Enhetens sort och namn blir noder.
    fn nodes(&mut self) {
        for i in 0..self.devs.len() {
            let d = &self.devs[i];
            let svis: Vec<&CIf> = d
                .ifs
                .iter()
                .filter(|x| x.svi().is_some() && x.addressed())
                .collect();
            let kind_line = d.src.kind.as_str();
            let is_switch = if d.src.natlabb && !kind_line.is_empty() {
                kind_line.starts_with("switch")
            } else {
                d.ifs.iter().any(|x| x.switchport || x.svi().is_some())
                    || d.global("vlan ")
                    || d.global("spanning-tree ")
            };
            let given = self.kinds.get(&d.src.name).copied();
            let is_switch = match given {
                Some(k) if k.is_switch() => true,
                Some(NodeKind::Pc | NodeKind::Container) => false,
                _ => is_switch,
            };
            let protocols = d.global("router ");
            let routing = !d.global("no ip routing")
                && (d.global("ip routing")
                    || protocols
                    || svis.len() >= 2
                    // Junos och RouterOS routar alltid mellan sina adresser.
                    || d.neutral.is_some() && !svis.is_empty()
                    || svis.iter().any(|x| !x.standby.is_empty())
                    || d.ifs.iter().any(|x| x.routed && x.addressed()));
            let l3 = is_switch && routing && !d.src.natlabb;
            let l2 = d
                .ifs
                .iter()
                .any(|x| x.is_physical() && !x.routed && !x.addressed());
            let ovs = d.src.natlabb && kind_line == "switch ovs";
            let original = d.src.name.clone();
            let wanted = clean_name(&original);
            let routed_only = l3 && !l2 && svis.is_empty();
            let switch_kind = if ovs {
                NodeKind::OvsSwitch
            } else {
                NodeKind::Switch
            };
            let id = if is_switch && !routed_only {
                Some(self.add_node(switch_kind, &wanted))
            } else {
                None
            };
            let router = if l3 || !is_switch {
                let name = if id.is_some() {
                    fit(&wanted, "-l3")
                } else {
                    wanted.clone()
                };
                let kind = given
                    .filter(|k| matches!(k, NodeKind::Pc | NodeKind::Container))
                    .unwrap_or(NodeKind::Router);
                Some(self.add_node(kind, &name))
            } else {
                None
            };
            let name = self.node_name(id.or(router).unwrap_or_default());
            if name != original {
                self.assume(format!("{original} heter {name} i ritningen."));
            }
            if let (Some(s), Some(r)) = (id, router) {
                self.assume(format!(
                    "L3-switchen {name} blev switchen {} och routern {} (SVI och routade portar).",
                    self.node_name(s),
                    self.node_name(r)
                ));
            }
            let d = &mut self.devs[i];
            d.name = name;
            d.switch = id;
            d.router = router;
            d.ovs = ovs;
        }
    }

    fn mentioned(&self, p: Port, parsed: &Parsed) -> bool {
        let d = &self.devs[p.0];
        let c = &d.ifs[p.1].canon;
        parsed
            .neighbors
            .iter()
            .any(|n| &n.local == c && n.owner.eq_ignore_ascii_case(&d.src.name))
            || d.src.hints.iter().any(|h| &h.0 == c)
    }

    /// Noden och namnet för varje port som används.
    fn place(&mut self, parsed: &Parsed) {
        for dev in 0..self.devs.len() {
            let mut used: Vec<usize> = Vec::new();
            for at in 0..self.devs[dev].ifs.len() {
                let d = &self.devs[dev];
                let i = &d.ifs[at];
                if !i.is_physical() {
                    continue;
                }
                let routed = d.router.is_some() && (d.switch.is_none() || i.routed || i.has_ip());
                let configured = if routed {
                    i.has_ip()
                        || i.nat
                        || i.wanted
                        || !i.v6.is_empty()
                        || d.children(&i.canon).next().is_some()
                        || i.lines.iter().any(|l| l.text.starts_with("ip helper-address"))
                } else {
                    i.trunk || i.explicit_access || i.access.is_some() || i.allowed.is_some() || i.wanted
                };
                if configured || i.group.is_some() || !i.desc.is_empty() || self.mentioned((dev, at), parsed)
                {
                    used.push(at);
                } else if !i.lines.is_empty() || !routed {
                    let text = format!("interface {}", i.shown);
                    let no = i.no;
                    self.skip(
                        dev,
                        no,
                        &text,
                        "porten har varken granne eller inställningar som går att rita",
                    );
                }
            }
            used.sort_by_key(|&at| order(&self.devs[dev].ifs[at].canon));
            // Routerns `eth0` går till den egna switchen när enheten har båda.
            let has_trunk = self.devs[dev].switch.is_some() && self.devs[dev].router.is_some();
            let mut eth = u32::from(has_trunk && self.devs[dev].ifs.iter().any(|x| x.svi().is_some()));
            for at in used {
                let d = &self.devs[dev];
                let i = &d.ifs[at];
                let routed = d.router.is_some() && (d.switch.is_none() || i.routed || i.has_ip());
                let Some(node) = (if routed { d.router } else { d.switch }) else {
                    continue;
                };
                let hint = d.src.hints.iter().find(|h| h.0 == i.canon).map(|h| h.1.clone());
                let name = match hint {
                    Some(h) if valid_ifname(&h) => h,
                    _ if routed => {
                        eth += 1;
                        format!("eth{}", eth - 1)
                    }
                    _ => {
                        let base = fit(&self.node_name(node), &port_tag(&i.canon));
                        self.unique(&base)
                    }
                };
                if !routed {
                    self.taken.insert(name.to_ascii_lowercase());
                }
                self.devs[dev].ifs[at].at = Some((node, name));
            }
        }
    }

    fn cabled(&self, p: Port) -> bool {
        let Some((node, name)) = &self.devs[p.0].ifs[p.1].at else {
            return true;
        };
        self.end(*node, name).is_some()
    }

    fn end(&self, node: NodeId, name: &str) -> Option<LinkId> {
        self.t
            .links_of(node)
            .find(|l| l.ends_for(node).is_some_and(|(e, _)| e.iface.name == name))
            .map(|l| l.id)
    }

    fn cable(&mut self, a: (NodeId, String), b: (NodeId, String)) -> Option<LinkId> {
        if a.0 == b.0 || self.t.links.len() >= MAX_LINKS {
            return None;
        }
        let id = self.t.add_link(a.0, b.0);
        let l = self.t.link_mut(id)?;
        l.a.iface.name = a.1;
        l.b.iface.name = b.1;
        Some(id)
    }

    fn describe(&self, p: Port) -> String {
        let d = &self.devs[p.0];
        format!("{} {}", d.name, d.ifs[p.1].shown)
    }

    /// Kabel mellan två portar; kanalgruppens övriga portar paras ihop.
    fn link(&mut self, a: Port, b: Port, why: Option<&str>) {
        if a.0 == b.0 || self.cabled(a) || self.cabled(b) {
            return;
        }
        let (Some(x), Some(y)) = (
            self.devs[a.0].ifs[a.1].at.clone(),
            self.devs[b.0].ifs[b.1].at.clone(),
        ) else {
            return;
        };
        if self.cable(x, y).is_none() {
            return;
        }
        // Med projektets egna kablar paras inga fler portar ihop.
        if self.exact {
            return;
        }
        if let Some(why) = why {
            let text = format!(
                "Kabeln mellan {} och {} är antagen ({why}).",
                self.describe(a),
                self.describe(b)
            );
            self.assume(text);
        }
        let rest = |d: &Dev, at: usize| -> Vec<usize> {
            let Some((g, _)) = d.ifs[at].group else {
                return Vec::new();
            };
            (0..d.ifs.len())
                .filter(|&i| i != at && d.ifs[i].group.is_some_and(|x| x.0 == g))
                .collect()
        };
        let (ra, rb) = (rest(&self.devs[a.0], a.1), rest(&self.devs[b.0], b.1));
        for (i, j) in ra.into_iter().zip(rb) {
            if !self.cabled((a.0, i))
                && !self.cabled((b.0, j))
                && let (Some(x), Some(y)) =
                    (self.devs[a.0].ifs[i].at.clone(), self.devs[b.0].ifs[j].at.clone())
            {
                self.cable(x, y);
            }
        }
    }

    /// En enhet som bara nämns (dator eller okänd granne) i andra änden.
    fn stub(&mut self, port: Port, name: &str, kind: NodeKind) -> bool {
        if self.cabled(port) {
            return false;
        }
        let key = name.to_ascii_lowercase();
        let node = match self.stubs.get(&key) {
            Some(&n) => n,
            None => {
                if self.stub_count >= MAX_STUBS {
                    return false;
                }
                self.stub_count += 1;
                let n = self.add_node(kind, &clean_name(name));
                self.stubs.insert(key, n);
                n
            }
        };
        let Some(x) = self.devs[port.0].ifs[port.1].at.clone() else {
            return false;
        };
        let kind = self.t.node(node).map_or(NodeKind::Pc, |n| n.kind);
        let n = self.t.links_of(node).count();
        let theirs = if kind.is_switch() {
            let base = fit(&self.node_name(node), &format!("-p{n}"));
            self.unique(&base)
        } else {
            format!("eth{n}")
        };
        self.cable(x, (node, theirs)).is_some()
    }

    fn find_dev(&self, name: &str) -> Option<usize> {
        self.devs
            .iter()
            .position(|d| d.src.name.eq_ignore_ascii_case(name))
    }

    fn all_ports(&self) -> Vec<Port> {
        self.devs
            .iter()
            .enumerate()
            .flat_map(|(d, dev)| {
                let mut v: Vec<usize> = (0..dev.ifs.len()).filter(|&i| dev.ifs[i].at.is_some()).collect();
                v.sort_by_key(|&i| order(&dev.ifs[i].canon));
                v.into_iter().map(move |i| (d, i))
            })
            .collect()
    }

    fn on_switch(&self, p: Port) -> bool {
        let d = &self.devs[p.0];
        d.ifs[p.1].at.as_ref().is_some_and(|a| Some(a.0) == d.switch)
    }

    /// Kablarna ur Nätlabbs egna kommentarer.
    fn cable_hints(&mut self) {
        for p in self.all_ports() {
            let d = &self.devs[p.0];
            if !d.src.natlabb || self.cabled(p) {
                continue;
            }
            let canon = &d.ifs[p.1].canon;
            let Some(peer) = d.src.hints.iter().find(|h| &h.0 == canon).map(|h| h.2.clone()) else {
                continue;
            };
            let me = d.src.name.clone();
            match self.find_dev(&peer) {
                Some(o) => {
                    let back = self
                        .all_ports()
                        .into_iter()
                        .filter(|q| q.0 == o && !self.cabled(*q))
                        .find(|q| {
                            let c = &self.devs[o].ifs[q.1].canon;
                            self.devs[o]
                                .src
                                .hints
                                .iter()
                                .any(|h| &h.0 == c && h.2.eq_ignore_ascii_case(&me))
                        });
                    if let Some(q) = back {
                        self.link(p, q, None);
                    }
                }
                None => {
                    self.stub(p, &peer, NodeKind::Pc);
                }
            }
        }
    }

    fn cable_neighbors(&mut self, parsed: &Parsed) {
        for n in &parsed.neighbors {
            let owner = self.find_dev(&n.owner).or_else(|| {
                // En egen fil per enhet, t.ex. `R1-cdp.txt`.
                let matches: Vec<usize> = (0..self.devs.len())
                    .filter(|&i| {
                        n.owner
                            .to_ascii_lowercase()
                            .starts_with(&self.devs[i].src.name.to_ascii_lowercase())
                    })
                    .collect();
                matches.into_iter().max_by_key(|&i| self.devs[i].src.name.len())
            });
            let Some(owner) = owner else {
                self.report.skip(format!(
                    "Grannen {} på {}: det går inte att se vilken enhet utskriften kommer från.",
                    n.device, n.local
                ));
                continue;
            };
            let Some(a) = self.devs[owner].find(&n.local) else {
                continue;
            };
            match self.find_dev(&n.device) {
                Some(o) => {
                    if let Some(b) = self.devs[o].find(&n.port) {
                        self.link((owner, a), (o, b), None);
                    }
                }
                None => {
                    let kind = if n.router {
                        NodeKind::Router
                    } else if n.switch {
                        NodeKind::Switch
                    } else {
                        NodeKind::Pc
                    };
                    if self.stub((owner, a), &n.device, kind) {
                        self.assume(format!(
                            "{} finns bara som granne till {}: den har inga inställningar.",
                            n.device, self.devs[owner].name
                        ));
                    }
                }
            }
        }
    }

    fn cable_descriptions(&mut self) {
        for p in self.all_ports() {
            if self.cabled(p) {
                continue;
            }
            let desc = self.devs[p.0].ifs[p.1].desc.clone();
            let words: Vec<&str> = desc
                .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')))
                .filter(|w| !w.is_empty())
                .collect();
            let Some((at, o)) = words.iter().enumerate().find_map(|(i, w)| {
                self.find_dev(w.trim_end_matches('.'))
                    .filter(|&o| o != p.0)
                    .map(|o| (i, o))
            }) else {
                continue;
            };
            let named = words[at + 1..]
                .iter()
                .find_map(|w| canon(w))
                .and_then(|c| self.devs[o].find(&c))
                // Junos och RouterOS egna namn, t.ex. `ge-0/0/1` eller `ether2`.
                .or_else(|| {
                    let d = &self.devs[o];
                    d.neutral?;
                    words[at + 1..]
                        .iter()
                        .find_map(|w| d.ifs.iter().position(|i| i.shown.eq_ignore_ascii_case(w)))
                });
            let me = self.devs[p.0].src.name.to_ascii_lowercase();
            let q = named.map(|i| (o, i)).or_else(|| {
                let free: Vec<Port> = self
                    .all_ports()
                    .into_iter()
                    .filter(|q| q.0 == o && !self.cabled(*q))
                    .collect();
                free.iter()
                    .copied()
                    .find(|q| self.devs[o].ifs[q.1].desc.to_ascii_lowercase().contains(&me))
                    .or_else(|| {
                        // Samma slags port först: trunk till trunk, nät till nät.
                        let mine = &self.devs[p.0].ifs[p.1];
                        free.iter().copied().find(|q| {
                            let other = &self.devs[o].ifs[q.1];
                            other.trunk == mine.trunk && other.has_ip() == mine.has_ip()
                        })
                    })
            });
            if let Some(q) = q {
                self.link(p, q, Some("beskrivningen"));
            }
        }
    }

    fn subif_vids(&self, p: Port) -> Vec<u16> {
        let d = &self.devs[p.0];
        d.children(&d.ifs[p.1].canon)
            .filter_map(|s| s.encap.map(|e| e.0))
            .collect()
    }

    fn cable_sticks(&mut self) {
        for p in self.all_ports() {
            let vids = self.subif_vids(p);
            if vids.is_empty() || self.cabled(p) {
                continue;
            }
            let mut found: Vec<(bool, Port)> = self
                .all_ports()
                .into_iter()
                .filter(|&q| q.0 != p.0 && !self.cabled(q) && self.on_switch(q))
                .filter_map(|q| {
                    let i = &self.devs[q.0].ifs[q.1];
                    let fits = i.trunk
                        && i.allowed
                            .as_ref()
                            .is_none_or(|a| vids.iter().all(|v| a.contains(v)));
                    let exact = i.allowed.as_ref().is_some_and(|a| a.len() == vids.len());
                    fits.then_some((!exact, q))
                })
                .collect();
            found.sort_by_key(|f| f.0);
            if let Some(&(_, q)) = found.first() {
                self.link(p, q, Some("undergränssnitt mot en trunk med samma VLAN"));
            }
        }
    }

    /// Näten på en routerport och dess undergränssnitt.
    fn nets(&self, p: Port) -> Vec<(u32, u8)> {
        let d = &self.devs[p.0];
        let own = d.ifs[p.1].ips.iter();
        own.chain(d.children(&d.ifs[p.1].canon).flat_map(|s| s.ips.iter()))
            .map(|&(a, l)| network(a, l))
            .filter(|n| n.1 < 32)
            .collect()
    }

    /// (enhet, VLAN) för SVI:er i nätet.
    fn svi_of(&self, net: (u32, u8)) -> Vec<(usize, u16)> {
        self.devs
            .iter()
            .enumerate()
            .flat_map(|(d, dev)| {
                dev.ifs.iter().filter_map(move |i| {
                    let v = i.svi()?;
                    i.ips.iter().any(|&(a, l)| network(a, l) == net).then_some((d, v))
                })
            })
            .collect()
    }

    fn cable_subnets(&mut self) {
        let mut nets: BTreeMap<(u32, u8), Vec<Port>> = BTreeMap::new();
        for p in self.all_ports() {
            if !self.on_switch(p) && !self.cabled(p) {
                for n in self.nets(p) {
                    nets.entry(n).or_default().push(p);
                }
            }
        }
        let mut shared = 0;
        for (net, ports) in nets {
            let text = format!("{}/{}", Ipv4Addr::from(net.0), net.1);
            let free: Vec<Port> = ports.into_iter().filter(|&p| !self.cabled(p)).collect();
            let svis = self.svi_of(net);
            if !svis.is_empty() {
                // En port i VLAN:et på den switch som har adressen.
                for p in free {
                    let q = self.all_ports().into_iter().find(|&q| {
                        q.0 != p.0
                            && self.on_switch(q)
                            && !self.cabled(q)
                            && !self.devs[q.0].ifs[q.1].trunk
                            && svis.contains(&(q.0, self.devs[q.0].ifs[q.1].access.unwrap_or(1)))
                    });
                    if let Some(q) = q {
                        self.link(p, q, Some("samma nät som VLAN:ets adress"));
                    }
                }
            } else if let [a, b] = free[..] {
                self.link(a, b, Some(&format!("båda har adresser i {text}")));
            } else if free.len() > 2 {
                shared += 1;
                let sw = self.add_node(NodeKind::Switch, &format!("net{shared}"));
                let name = self.node_name(sw);
                for p in free {
                    if let Some(x) = self.devs[p.0].ifs[p.1].at.clone() {
                        let base = fit(&name, &format!("-p{}", self.t.links_of(sw).count()));
                        let theirs = self.unique(&base);
                        self.cable(x, (sw, theirs));
                    }
                }
                self.assume(format!(
                    "Switchen {name} är antagen för nätet {text}, som fler än två enheter delar."
                ));
            }
        }
    }

    fn cable_trunks(&mut self) {
        for p in self.all_ports() {
            let i = &self.devs[p.0].ifs[p.1];
            if !i.trunk || !self.on_switch(p) || self.cabled(p) || i.shutdown {
                continue;
            }
            let allowed = i.allowed.clone();
            let free: Vec<Port> = self
                .all_ports()
                .into_iter()
                .filter(|&q| {
                    let j = &self.devs[q.0].ifs[q.1];
                    q.0 != p.0 && self.on_switch(q) && !self.cabled(q) && j.trunk && !j.shutdown
                })
                .collect();
            let q = free
                .iter()
                .copied()
                .find(|q| self.devs[q.0].ifs[q.1].allowed == allowed)
                .or_else(|| free.first().copied());
            if let Some(q) = q {
                self.link(p, q, Some("två trunkar utan känd granne"));
            }
        }
    }

    /// Det som saknar andra ände får en dator, eller sägs bort.
    fn leftovers(&mut self) {
        for p in self.all_ports() {
            if self.cabled(p) {
                continue;
            }
            let i = &self.devs[p.0].ifs[p.1];
            let text = format!("interface {}", i.shown);
            let no = i.no;
            let wants = if self.on_switch(p) {
                !i.trunk && (i.explicit_access || !i.desc.is_empty())
            } else {
                i.addressed()
            };
            if wants && !i.shutdown {
                let name = format!("pc{}", self.stub_count + 1);
                if self.stub(p, &name, NodeKind::Pc) {
                    let what = self.describe(p);
                    self.assume(format!(
                        "En dator utan adress ({name}) ritades på {what}: inget känt i andra änden."
                    ));
                    continue;
                }
            }
            self.skip(p.0, no, &text, "inget känt i andra änden");
        }
    }

    /// Inställda portar utan kabel i projektet sägs bort.
    fn unconnected(&mut self) {
        for p in self.all_ports() {
            if self.cabled(p) {
                continue;
            }
            let i = &self.devs[p.0].ifs[p.1];
            let (text, no) = (format!("interface {}", i.shown), i.no);
            self.skip(p.0, no, &text, "inget är kopplat till porten i projektet");
        }
    }

    /// Trunken mellan switchen och dess egen router, med SVI:ernas VLAN.
    fn svi_trunks(&mut self) {
        for dev in 0..self.devs.len() {
            let d = &self.devs[dev];
            if d.router.is_none() {
                // Nätlabbs egen L3-switch: SVI:erna står i routerns utskrift,
                // när den är med.
                let router = fit(&d.src.name, "-l3");
                if d.src.natlabb && self.devs.iter().any(|x| x.src.name == router) {
                    continue;
                }
                let lost: Vec<(usize, String)> = d
                    .ifs
                    .iter()
                    .filter(|i| i.svi().is_some() && i.addressed())
                    .map(|i| (i.no, format!("interface {}", i.shown)))
                    .collect();
                for (no, text) in lost {
                    self.skip(dev, no, &text, "Nätlabbs switchar har ingen egen adress");
                }
                continue;
            }
            let d = &self.devs[dev];
            let (Some(sw), Some(r)) = (d.switch, d.router) else {
                continue;
            };
            let mut vids: Vec<u16> = d
                .ifs
                .iter()
                .filter(|i| !i.shutdown && i.addressed())
                .filter_map(CIf::svi)
                .collect();
            vids.sort_unstable();
            vids.dedup();
            if vids.is_empty() {
                continue;
            }
            let base = fit(&self.node_name(sw), "-l3");
            let port = self.unique(&base);
            let Some(id) = self.cable((sw, port), (r, "eth0".into())) else {
                continue;
            };
            crate::l3switch::set_trunk(&mut self.t, id, sw, vids);
        }
    }

    /// Nätlabbs namn på ett gränssnitt i enheten, för noden `node`.
    fn name_on(&self, dev: usize, node: NodeId, c: &str) -> Option<String> {
        let d = &self.devs[dev];
        let i = &d.ifs[d.find(c)?];
        if let Some(v) = i.svi() {
            return (Some(node) == d.router).then(|| {
                if d.switch.is_none() {
                    None
                } else if v == 1 {
                    Some("eth0".to_string())
                } else {
                    Some(format!("eth0.{v}"))
                }
            })?;
        }
        if let Some(parent) = i.parent() {
            let p = &d.ifs[d.find(parent)?];
            let (n, name) = p.at.clone()?;
            let (vid, native) = i.encap?;
            return (n == node).then(|| if native { name } else { format!("{name}.{vid}") });
        }
        let (n, name) = i.at.clone()?;
        (n == node).then_some(name)
    }

    /// Byter Ciscos gränssnittsnamn mot Nätlabbs i en rad.
    fn translate(&self, dev: usize, node: NodeId, text: &str) -> String {
        // Ett listnamn som `Vlan10` är inget gränssnitt.
        if text.starts_with("ip access-") {
            return text.to_string();
        }
        let words: Vec<String> = text
            .split_whitespace()
            .map(|w| {
                canon(w)
                    .filter(|_| w.starts_with(|c: char| c.is_ascii_alphabetic()))
                    .and_then(|c| self.name_on(dev, node, &c))
                    .unwrap_or_else(|| w.to_string())
            })
            .collect();
        words.join(" ")
    }

    /// Kör en rad i kommandotolken och gör ändringen i ritningen.
    fn run(&mut self, s: &mut Session, line: &str) -> Result<(), String> {
        let ctx = Context {
            topo: &self.t,
            built: None,
        };
        match s.execute(ctx, line) {
            Ok(Reply::Text(t)) if t.starts_with('%') => Err(t),
            Ok(Reply::Text(_)) => Ok(()),
            Ok(Reply::Edits { edits, .. }) => {
                let mut new = self.t.clone();
                for e in &edits {
                    control::apply_edit(&mut new, e).map_err(|e| format!("{e:#}"))?;
                }
                self.t = new;
                Ok(())
            }
            Ok(_) => Err("raden är ingen inställning".into()),
            Err(f) => Err(f.msg),
        }
    }

    fn interface(&mut self, dev: usize, node: NodeId, at: usize, s: &mut Session) {
        let d = &self.devs[dev];
        let i = &d.ifs[at];
        let Some(name) = self.name_on(dev, node, &i.canon) else {
            return;
        };
        let mut lines = i.lines.clone();
        let extra = |text: String| Line { no: i.no, text };
        if Some(node) == d.switch && i.trunk && i.allowed.is_none() {
            let mut all: Vec<u16> = vec![1];
            for b in &d.globals {
                if let Some(v) = b.head.text.strip_prefix("vlan ") {
                    all.extend(vlan_list(v.trim()).unwrap_or_default());
                }
            }
            all.extend(d.ifs.iter().filter_map(|x| x.access));
            all.extend(d.ifs.iter().filter_map(CIf::svi));
            all.sort_unstable();
            all.dedup();
            let list: Vec<String> = all.iter().map(u16::to_string).collect();
            lines.push(extra(format!("switchport trunk allowed vlan {}", list.join(","))));
        }
        // Utskriften säger inget om otaggat VLAN när ritningen inte har något.
        if d.src.natlabb && i.trunk && !i.native_line {
            lines.push(extra("no switchport trunk native vlan".into()));
        }
        let (shown, no, dhcp) = (i.shown.clone(), i.no, i.dhcp);
        let d_eigrp = d.global("router eigrp ");
        s.mode = Mode::Config;
        if let Err(why) = self.run(s, &format!("interface {name}")) {
            self.skip(dev, no, &format!("interface {shown}"), &why);
            return;
        }
        for l in lines {
            if l.text.starts_with("ip ospf hello-interval ") || (d_eigrp && eigrp_line(&l.text)) {
                continue;
            }
            let text = self.translate(dev, node, &l.text);
            if let Err(why) = self.run(s, &text) {
                self.skip(dev, l.no, &l.text, &why);
            }
        }
        if dhcp
            && let Some(id) = self.end(node, &name)
            && let Some(l) = self.t.link_mut(id)
        {
            let e = if l.a.node == node { &mut l.a } else { &mut l.b };
            e.iface.dhcp = true;
        }
    }

    /// Ett block utanför gränssnitten.
    fn block(&mut self, dev: usize, node: NodeId, b: &Block, s: &mut Session) {
        let head = b.head.text.as_str();
        if meaningless(head) {
            self.report.ignored += 1 + b.children.len();
            return;
        }
        s.mode = Mode::Config;
        let text = self.translate(dev, node, &shorten(head));
        let result = self.run(s, &text);
        let inside = !matches!(s.mode, Mode::Config);
        if let Err(why) = result {
            self.skip(dev, b.head.no, head, &why);
            for l in &b.children {
                self.skip(dev, l.no, &l.text, "hör till raden ovanför");
            }
            return;
        }
        // Familjer utöver IPv4 unicast hoppas över helt.
        let mut other_family = false;
        // `passive-interface` kräver att gränssnittet redan är med i OSPF.
        let mut children: Vec<&Line> = b.children.iter().collect();
        children.sort_by_key(|l| l.text.starts_with("passive-interface "));
        for l in children {
            let low = l.text.to_ascii_lowercase();
            if low == "exit-address-family" {
                other_family = false;
                self.report.ignored += 1;
                continue;
            }
            if let Some(f) = low.strip_prefix("address-family ") {
                other_family = f != "ipv4" && f != "ipv4 unicast";
                if other_family {
                    self.skip(dev, l.no, &l.text, "adressfamiljen stöds inte");
                }
                continue;
            }
            if other_family {
                self.skip(dev, l.no, &l.text, "hör till en adressfamilj som inte stöds");
                continue;
            }
            if meaningless(&low) || (low.starts_with("neighbor ") && low.ends_with(" activate")) {
                self.report.ignored += 1;
                continue;
            }
            if !inside {
                self.skip(dev, l.no, &l.text, "hör till raden ovanför");
                continue;
            }
            let text = self.translate(dev, node, &shorten(&l.text));
            if let Err(why) = self.run(s, &text) {
                self.skip(dev, l.no, &l.text, &why);
            }
        }
    }

    fn settings(&mut self, dev: usize) {
        let (sw, r) = (self.devs[dev].switch, self.devs[dev].router);
        let natlabb = self.devs[dev].src.natlabb;
        let no_ip_routing = self.devs[dev].global("no ip routing");
        let no_stp = self.devs[dev].global("no spanning-tree vlan");
        // Cisco kör spanning tree om det inte är avstängt.
        if let Some(n) = sw.and_then(|id| self.t.node_mut(id)) {
            n.switch.stp = !natlabb && !no_stp;
        }
        let globals: Vec<&'a Block> = self.devs[dev].globals.clone();
        let switch_only = |t: &str| {
            ["vlan ", "spanning-tree", "monitor ", "ip dhcp snooping"]
                .iter()
                .any(|p| t.starts_with(p))
        };
        let vrf = |t: &str| t.starts_with("vrf definition ") || t.starts_with("ip vrf ");
        for node in [sw, r].into_iter().flatten() {
            let is_switch = Some(node) == sw;
            let mut s = Session::new(node);
            for b in globals.iter().filter(|b| !is_switch && vrf(&b.head.text)) {
                self.block(dev, node, b, &mut s);
            }
            let d = &self.devs[dev];
            let mut ifs: Vec<usize> = (0..d.ifs.len())
                .filter(|&i| self.name_on(dev, node, &d.ifs[i].canon).is_some())
                .filter(|&i| !d.ifs[i].canon.starts_with("port-channel"))
                .collect();
            // Fysiska portar först, sedan under- och VLAN-gränssnitt; accessportar
            // före trunkar så att trunkarnas VLAN är kända.
            ifs.sort_by_key(|&i| {
                let x = &d.ifs[i];
                (!x.is_physical(), x.trunk, order(&x.canon))
            });
            for at in ifs {
                self.interface(dev, node, at, &mut s);
            }
            // En switchutskrifts routing står också i dess routers.
            let companions = natlabb && is_switch;
            for b in globals.iter().filter(|b| !vrf(&b.head.text)) {
                let head = &b.head.text;
                if companions
                    && ["ip routing", "no ip routing", "ip default-gateway", "route-map "]
                        .iter()
                        .any(|p| head.starts_with(p))
                {
                    continue;
                }
                let here = if sw.is_some() && r.is_some() {
                    switch_only(&b.head.text) == is_switch
                } else {
                    true
                };
                if here {
                    self.block(dev, node, b, &mut s);
                }
            }
            self.eigrp_interfaces(dev, node, &mut s);
            s.mode = Mode::Config;
            let ctx = Context {
                topo: &self.t,
                built: None,
            };
            if let Ok(Reply::Text(notes)) = s.execute(ctx, "end") {
                for n in notes.lines().filter(|n| !n.is_empty()) {
                    self.report
                        .skip(format!("{}: {}", self.devs[dev].name, n.trim_start_matches("% ")));
                }
            }
        }
        if let Some(node) = r {
            self.hello_timers(dev, node);
        }
        if let Some(id) = r {
            let lo = self.devs[dev].loopback;
            if let Some(n) = self.t.node_mut(id) {
                n.ns.forwarding = !no_ip_routing;
                if let Some(lo) = lo {
                    if let Some(o) = &mut n.ns.routing.ospf
                        && o.router_id.is_empty()
                    {
                        o.router_id = lo.to_string();
                    }
                    if let Some(b) = &mut n.ns.routing.bgp
                        && b.router_id.is_empty()
                    {
                        b.router_id = lo.to_string();
                    }
                }
            }
        }
    }

    /// Gränssnittens EIGRP-rader går först att köra när `router eigrp` är
    /// inläst.
    fn eigrp_interfaces(&mut self, dev: usize, node: NodeId, s: &mut Session) {
        if self.t.node(node).is_none_or(|n| n.ns.eigrp.is_none()) {
            return;
        }
        let todo: Vec<(String, Vec<Line>)> = self.devs[dev]
            .ifs
            .iter()
            .filter_map(|i| {
                let lines: Vec<Line> = i.lines.iter().filter(|l| eigrp_line(&l.text)).cloned().collect();
                let name = self.name_on(dev, node, &i.canon)?;
                (!lines.is_empty()).then_some((name, lines))
            })
            .collect();
        for (name, lines) in todo {
            s.mode = Mode::Config;
            if self.run(s, &format!("interface {name}")).is_err() {
                continue;
            }
            for l in lines {
                let text = self.translate(dev, node, &l.text);
                if let Err(why) = self.run(s, &text) {
                    self.skip(dev, l.no, &l.text, &why);
                }
            }
        }
    }

    /// `ip ospf hello-interval` sätts när OSPF finns, alltså efter routerblocken.
    fn hello_timers(&mut self, dev: usize, node: NodeId) {
        let hello = self.devs[dev].ifs.iter().flat_map(|i| &i.lines).find_map(|l| {
            l.text
                .strip_prefix("ip ospf hello-interval ")?
                .trim()
                .parse()
                .ok()
        });
        if let Some(h) = hello
            && let Some(o) = self.t.node_mut(node).and_then(|n| n.ns.routing.ospf.as_mut())
        {
            o.hello = h;
        }
    }

    /// `standby` blir HSRP och `vrrp` blir VRRP.
    fn gateways(&mut self, dev: usize) {
        let Some(node) = self.devs[dev].router else {
            return;
        };
        for at in 0..self.devs[dev].ifs.len() {
            let i = &self.devs[dev].ifs[at];
            if i.standby.is_empty() {
                continue;
            }
            let (lines, ips, shown) = (i.standby.clone(), i.ips.clone(), i.shown.clone());
            let Some(name) = self.name_on(dev, node, &i.canon) else {
                for l in lines {
                    self.skip(dev, l.no, &l.text, "gränssnittet finns inte i ritningen");
                }
                continue;
            };
            #[derive(Default)]
            struct Group {
                vip: Option<Ipv4Addr>,
                priority: Option<u32>,
                preempt: Option<bool>,
                delay: u16,
                hello: u16,
                hold: u16,
                track: Vec<crate::hsrp::Track>,
                line: usize,
            }
            let mut v2 = false;
            // (VRRP?, gruppnummer)
            let mut groups: BTreeMap<(bool, u32), Group> = BTreeMap::new();
            for l in &lines {
                let low = l.text.to_ascii_lowercase();
                let mut w: Vec<&str> = low.split_whitespace().collect();
                let off = w.first() == Some(&"no");
                if off {
                    w.remove(0);
                }
                let vrrp = w.first() == Some(&"vrrp");
                if !vrrp && w.get(1) == Some(&"version") {
                    v2 = !off && w.get(2) == Some(&"2");
                    continue;
                }
                let number = w.get(1).and_then(|n| n.parse::<u32>().ok());
                let rest = &w[(if number.is_some() { 2 } else { 1 }).min(w.len())..];
                let g = groups.entry((vrrp, number.unwrap_or(0))).or_default();
                g.line = l.no;
                match rest {
                    ["ip", a] if !off => g.vip = a.parse().ok(),
                    ["priority", p] => g.priority = p.parse().ok(),
                    ["preempt"] => g.preempt = Some(!off),
                    ["preempt", "delay", "minimum", d] if !off => {
                        g.preempt = Some(true);
                        g.delay = d.parse().unwrap_or(0);
                    }
                    ["timers", "advertise", n] if vrrp => g.hello = n.parse().unwrap_or(0),
                    ["timers", h, d] => {
                        g.hello = h.parse().unwrap_or(0);
                        g.hold = d.parse().unwrap_or(0);
                    }
                    ["track", port, more @ ..] if !vrrp && !off => {
                        let decrement = match more {
                            [] => Some(crate::hsrp::DEFAULT_DECREMENT),
                            ["decrement", n] | [n] => n.parse().ok(),
                            _ => None,
                        };
                        // Gränssnittsnamnet med originalets versaler.
                        let port = l.text.split_whitespace().nth(3).unwrap_or(port);
                        match (canon(port), decrement) {
                            (Some(_), Some(decrement)) => g.track.push(crate::hsrp::Track {
                                iface: self.translate(dev, node, port),
                                decrement,
                            }),
                            _ => self.skip(dev, l.no, &l.text, "stöds inte av HSRP i Nätlabb"),
                        }
                    }
                    _ if vrrp => self.skip(dev, l.no, &l.text, "stöds inte av VRRP i Nätlabb"),
                    _ => self.skip(dev, l.no, &l.text, "stöds inte av HSRP i Nätlabb"),
                }
            }
            let mut used: BTreeSet<u8> = BTreeSet::new();
            for ((vrrp, number), g) in groups {
                let Some(vip) = g.vip else {
                    self.skip(dev, g.line, &shown, "gruppen saknar virtuell adress");
                    continue;
                };
                let len = ips
                    .iter()
                    .find(|&&(a, l)| network(a, l) == network(vip, l))
                    .map(|&(_, l)| l);
                let Some(len) = len else {
                    self.skip(
                        dev,
                        g.line,
                        &shown,
                        "den virtuella adressen ligger inte i gränssnittets nät",
                    );
                    continue;
                };
                if !vrrp {
                    let group = crate::hsrp::HsrpGroup {
                        iface: name.clone(),
                        group: u16::try_from(number).unwrap_or(u16::MAX),
                        v2,
                        address: format!("{vip}/{len}"),
                        priority: g.priority.unwrap_or(100).min(255) as u8,
                        preempt: g.preempt.unwrap_or(false),
                        preempt_delay: g.delay,
                        hello: g.hello,
                        hold: g.hold,
                        track: g.track,
                        ..Default::default()
                    };
                    match crate::hsrp::check(&group) {
                        Ok(()) => {
                            if let Some(n) = self.t.node_mut(node) {
                                n.ns.hsrp.push(group);
                            }
                        }
                        Err(e) => self.skip(dev, g.line, &shown, &e),
                    }
                    continue;
                }
                let mut vrid = u8::try_from(number).unwrap_or(0);
                if vrid == 0 || used.contains(&vrid) {
                    vrid = (1..=255).find(|v| !used.contains(v)).unwrap_or(1);
                    self.assume(format!(
                        "{} {shown}: grupp {number} fick VRRP-id {vrid}.",
                        self.devs[dev].name
                    ));
                }
                used.insert(vrid);
                let v = VrrpInstance {
                    iface: name.clone(),
                    vrid,
                    priority: g.priority.unwrap_or(100).clamp(1, 254) as u8,
                    address: format!("{vip}/{len}"),
                    nopreempt: !g.preempt.unwrap_or(true),
                    advert: u8::try_from(g.hello).unwrap_or(0),
                    track: String::new(),
                };
                if let Some(n) = self.t.node_mut(node) {
                    n.ns.vrrp.push(v);
                }
            }
        }
    }

    /// VRRP ur Nätlabbs egen kommentar.
    fn natlabb_vrrp(&mut self, dev: usize) {
        let Some(node) = self.devs[dev].router else {
            return;
        };
        for text in self.devs[dev].src.vrrp.clone() {
            // `1 på Gi0/0.10: 10.0.0.1/24, prioritet 110, ingen preempt`
            let parsed = (|| {
                let (vrid, rest) = text.split_once(" på ")?;
                let (port, rest) = rest.split_once(": ")?;
                let mut parts = rest.split(", ");
                let mut v = VrrpInstance {
                    vrid: vrid.trim().parse().ok()?,
                    address: parts.next()?.trim().to_string(),
                    priority: parts.next()?.strip_prefix("prioritet ")?.trim().parse().ok()?,
                    ..Default::default()
                };
                for p in parts {
                    if p == "ingen preempt" {
                        v.nopreempt = true;
                    } else if let Some(a) = p.strip_prefix("intervall ") {
                        v.advert = a.parse().ok()?;
                    } else if let Some(t) = p.strip_prefix("bevakar ") {
                        v.track = self.translate(dev, node, t);
                    }
                }
                let port = canon(port)?;
                let (base, sub) = match port.split_once('.') {
                    Some((b, s)) => (b.to_string(), Some(s.to_string())),
                    None => (port, None),
                };
                let name = self.name_on(dev, node, &base)?;
                v.iface = sub.map_or(name.clone(), |s| format!("{name}.{s}"));
                Some(v)
            })();
            match parsed {
                Some(v) => {
                    if let Some(n) = self.t.node_mut(node) {
                        n.ns.vrrp.push(v);
                    }
                }
                None => self.report.skip(format!("{}: VRRP {text}", self.devs[dev].name)),
            }
        }
    }

    /// Kanalgrupper blir bond, och portarna får Ciscos namn som beskrivning.
    fn finish_ports(&mut self) {
        let mut pairs: BTreeMap<(NodeId, NodeId), bool> = BTreeMap::new();
        let mut backup: BTreeSet<(NodeId, NodeId)> = BTreeSet::new();
        let mut names = Vec::new();
        for d in &self.devs {
            for i in &d.ifs {
                let Some((node, name)) = &i.at else { continue };
                let Some(id) = self.end(*node, name) else { continue };
                let text = match (d.src.natlabb, i.desc.is_empty()) {
                    (true, _) => i.desc.clone(),
                    (false, true) => i.shown.clone(),
                    (false, false) => format!("{}: {}", i.shown, i.desc),
                };
                names.push((id, *node, text));
                if let Some((_, on)) = i.group
                    && let Some(other) = self.t.link(id).map(|l| l.other(*node))
                {
                    let key = (*node.min(&other), *node.max(&other));
                    *pairs.entry(key).or_default() |= on;
                    if d.src.backup.contains(&i.canon) {
                        backup.insert(key);
                    }
                }
            }
        }
        for (id, node, text) in names {
            if let Some(l) = self.t.link_mut(id) {
                let e = if l.a.node == node { &mut l.a } else { &mut l.b };
                e.iface.description = text;
            }
        }
        for ((a, b), on) in pairs {
            let count = self.t.links_of(a).filter(|l| l.other(a) == b).count();
            let text = format!("{} och {}", self.node_name(a), self.node_name(b));
            if count < 2 {
                self.assume(format!(
                    "Kanalgruppen mellan {text} har bara en kabel och blev ingen bond."
                ));
                continue;
            }
            let mode = if backup.contains(&(a, b)) {
                BondMode::ActiveBackup
            } else {
                BondMode::Lacp
            };
            match bond::set(&mut self.t, a, b, Some(mode)) {
                Ok(_) if on => self.assume(format!(
                    "Den statiska kanalgruppen mellan {text} blev ett LACP-bond."
                )),
                Ok(_) => {}
                Err(e) => self.report.skip(format!("Bond mellan {text}: {e:#}")),
            }
        }
    }
}

fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_IFNAME
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Tillägg som Nätlabbs kommandon inte har.
fn shorten(line: &str) -> String {
    let w: Vec<&str> = line.split_whitespace().collect();
    match w.as_slice() {
        ["default-information", "originate", ..] => "default-information originate".into(),
        // `ip route nät mask hopp [avstånd] [name x] [permanent]`
        ["ip", "route", a, m, hop, rest @ ..]
            if rest
                .first()
                .is_some_and(|x| *x == "name" || *x == "permanent" || *x == "tag") =>
        {
            format!("ip route {a} {m} {hop}")
        }
        _ => line.to_string(),
    }
}

pub(super) fn build(
    parsed: &Parsed,
    mut others: Vec<device::Device>,
    mut report: Report,
    several_files: bool,
    name: &str,
) -> Import {
    let other_ifs: Vec<Vec<CIf>> = others.iter_mut().map(|d| std::mem::take(&mut d.ifs)).collect();
    report.skipped.extend(parsed.skipped.iter().cloned());
    let mut b = Builder {
        t: Topology {
            name: name.into(),
            ..Default::default()
        },
        devs: Vec::new(),
        report,
        taken: HashSet::new(),
        stubs: HashMap::new(),
        stub_count: 0,
        several_files,
        exact: parsed.exact,
        kinds: parsed.kinds.clone(),
    };
    for d in &parsed.devices {
        b.read(d);
    }
    for (d, ifs) in others.iter().zip(other_ifs) {
        b.read_neutral(d, ifs);
    }
    if b.exact {
        // Varje kabels port finns, även om inställningen inte nämner den.
        for n in &parsed.neighbors {
            if let Some(d) = b.find_dev(&n.owner) {
                b.devs[d].port(&n.local);
            }
        }
    }
    b.spread_channels();
    b.nodes();
    for dev in 0..b.devs.len() {
        let Some(n) = b.devs[dev].neutral else { continue };
        for (no, text, why) in &n.notes {
            b.skip(dev, *no, text, why);
        }
        b.report.assumed.extend(n.assumed.iter().cloned());
    }
    b.place(parsed);
    b.svi_trunks();
    b.cable_hints();
    b.cable_neighbors(parsed);
    if b.exact {
        b.unconnected();
    } else {
        b.cable_descriptions();
        b.cable_sticks();
        b.cable_subnets();
        b.cable_trunks();
        b.leftovers();
    }
    for dev in 0..b.devs.len() {
        if let Some(n) = b.devs[dev].neutral {
            b.apply_neutral(dev, n);
            continue;
        }
        b.settings(dev);
        b.gateways(dev);
        b.natlabb_vrrp(dev);
    }
    b.finish_ports();
    let positions = layout::auto_layout(&b.t, &layout::LayoutOpts::default());
    for n in &mut b.t.nodes {
        if let Some(p) = positions.get(&n.id) {
            n.pos = *p;
        }
    }
    for p in validate::validate(&b.t) {
        if p.severity == validate::Severity::Error {
            b.report.skip(format!("Kontrollen: {}", p.message));
        }
    }
    b.report.devices = b.devs.iter().map(|d| d.name.clone()).collect();
    Import {
        topo: b.t,
        report: b.report,
    }
}

/// Gränssnittsrader som hör till EIGRP.
fn eigrp_line(l: &str) -> bool {
    [
        "ip hello-interval eigrp ",
        "ip hold-time eigrp ",
        "delay ",
        "bandwidth ",
    ]
    .iter()
    .any(|p| l.starts_with(p))
}
