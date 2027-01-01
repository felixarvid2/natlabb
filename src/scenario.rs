//! Scenariogeneratorn: tar ett fungerande nät, stoppar in ett fel och ger användaren
//! uppdraget att hitta och rätta det.
//!
//! Felet väljs deterministiskt av ett frö. Varje val kontrolleras med `pathtrace::trace`:
//! det oskadade nätet ska nå fram mellan de två datorerna, det trasiga ska inte göra det.
//! Rättningen kontrolleras på samma sätt (`check_solved`), oavsett HUR användaren rättade.
//!
//! Brandväggen ligger inte i `pathtrace` (där är den bara en hypotes), så den här modulen har en
//! egen, löst tolkande utvärdering av nft-text (`firewall_block`): `ip saddr/daddr`,
//! `ip protocol icmp`, `iifname/oifname`, `ct state` och verdikten accept/drop/reject i kedjor
//! med hook `forward` (routrar på vägen) och `input` (målet). Allt annat i en regel tolkas som
//! att regeln inte matchar. Brandväggszoner och NAT (masquerade) modelleras av `pathtrace`, så
//! `NatWrong` och zonregler i `FirewallBlock` kontrolleras med samma spårning. DNS-fel
//! (`DnsWrong`) har ett namn som mål: `resolve_name` slår upp namnet som datorn själv gör
//! (dess namnservrar, zonerna och A-posterna), och uppdraget är löst först när namnet ger
//! samma adress som i det fungerande nätet och den adressen nås.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::frr::Routing;
use crate::model::{NodeId, NodeKind, SubIface, Topology, VlanMode};
use crate::pathtrace::{self, Hop, Outcome};
use crate::validate;

/// Sorts fel som kan stoppas in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FaultKind {
    VlanWrong,
    MaskWrong,
    MissingDefaultRoute,
    WrongGateway,
    /// Fel NAT-konfiguration: fel utgående gränssnitt eller ingen NAT på en router.
    NatWrong,
    VxlanWrong,
    FirewallBlock,
    IfaceDown,
    ForwardingOff,
    /// Ett DNS-fel: en post som pekar fel, saknas eller fel namnserver hos klienten.
    DnsWrong,
    /// En loop utan spanning tree: STP avslaget, eller en kabel för mycket.
    Loop,
    /// Ett OSPF-gränssnitt i fel area.
    OspfArea,
    /// Fel AS-nummer i BGP, det egna eller grannens.
    BgpAs,
    /// Ett gränssnitt som är passivt i OSPF eller RIP fast grannar ska finnas där.
    PassiveIface,
}

impl FaultKind {
    pub const ALL: [FaultKind; 14] = [
        FaultKind::VlanWrong,
        FaultKind::MaskWrong,
        FaultKind::MissingDefaultRoute,
        FaultKind::WrongGateway,
        FaultKind::NatWrong,
        FaultKind::VxlanWrong,
        FaultKind::FirewallBlock,
        FaultKind::IfaceDown,
        FaultKind::ForwardingOff,
        FaultKind::DnsWrong,
        FaultKind::Loop,
        FaultKind::OspfArea,
        FaultKind::BgpAs,
        FaultKind::PassiveIface,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FaultKind::VlanWrong => "Fel VLAN",
            FaultKind::MaskWrong => "Fel nätmask",
            FaultKind::MissingDefaultRoute => "Saknad rutt/standardgateway",
            FaultKind::WrongGateway => "Fel gateway",
            FaultKind::NatWrong => "Fel NAT",
            FaultKind::VxlanWrong => "Fel VXLAN",
            FaultKind::FirewallBlock => "Brandvägg blockerar",
            FaultKind::IfaceDown => "Gränssnitt avstängt",
            FaultKind::ForwardingOff => "Vidarebefordran av",
            FaultKind::DnsWrong => "Fel DNS",
            FaultKind::Loop => "Loop utan STP",
            FaultKind::OspfArea => "Fel OSPF-area",
            FaultKind::BgpAs => "Fel AS-nummer",
            FaultKind::PassiveIface => "Passivt gränssnitt",
        }
    }

    /// 1 = lätt, 2 = medel, 3 = svår.
    pub fn difficulty(self) -> u8 {
        match self {
            FaultKind::IfaceDown | FaultKind::ForwardingOff | FaultKind::MissingDefaultRoute => 1,
            FaultKind::MaskWrong
            | FaultKind::WrongGateway
            | FaultKind::VlanWrong
            | FaultKind::DnsWrong
            | FaultKind::Loop
            | FaultKind::BgpAs => 2,
            FaultKind::FirewallBlock
            | FaultKind::VxlanWrong
            | FaultKind::NatWrong
            | FaultKind::OspfArea
            | FaultKind::PassiveIface => 3,
        }
    }
}

/// Ett felsökningsuppdrag.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scenario {
    /// Det fungerande nätet.
    pub base: Topology,
    /// Nätet med felet. Det här laddas i ritningen.
    pub broken: Topology,
    pub fault: FaultKind,
    /// Datorn som ska nå fram, och adressen den ska nå.
    pub target: (NodeId, String),
    /// Tre ledtrådar, från vag till nästan själva svaret.
    pub hint_levels: Vec<String>,
    /// Vad felet var och hur det rättas.
    pub solution: String,
    pub seed: u64,
}

impl Scenario {
    /// Namnet på datorn som ska nå fram, ur `broken`.
    pub fn from_name(&self) -> String {
        self.broken
            .node(self.target.0)
            .map(|n| n.name.clone())
            .unwrap_or_default()
    }

    /// Uppdragstexten.
    pub fn mission(&self) -> String {
        format!(
            "Felsökningsuppdrag: {} kan inte nå {}. Hitta och rätta felet.",
            self.from_name(),
            self.target.1
        )
    }
}

/// Resultatet av `check_solved`.
#[derive(Clone, Debug, PartialEq)]
pub struct Solved {
    pub solved: bool,
    pub message: String,
}

// ---------------------------------------------------------------- slumptal

/// splitmix64: liten, snabb och tillräckligt bra för att välja fel.
#[derive(Clone, Debug)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Ett tal i `0..n` (`n` > 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

// ---------------------------------------------------------------- adresshjälpare

fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let len: u8 = len.trim().parse().ok()?;
    (len <= 32).then_some(())?;
    Some((ip.trim().parse().ok()?, len))
}

fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len as u32)
    }
}

pub(crate) fn in_net(ip: Ipv4Addr, net: Ipv4Addr, len: u8) -> bool {
    u32::from(ip) & mask(len) == u32::from(net) & mask(len)
}

/// Alla gränssnitt med adresser: (nod, gränssnittsnamn i kärnan, adress, prefix).
pub(crate) fn all_addrs(t: &Topology) -> Vec<(NodeId, String, Ipv4Addr, u8)> {
    let mut out = Vec::new();
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(n) = t.node(ep.node) else { continue };
            if !n.is_l3() {
                continue;
            }
            let name = t
                .placement(ep, peer)
                .map(|p| p.ifname)
                .unwrap_or_else(|| ep.iface.name.clone());
            for a in &ep.iface.addrs {
                if let Some((ip, len)) = parse_cidr(a) {
                    out.push((n.id, name.clone(), ip, len));
                }
            }
            for s in &ep.iface.vlans {
                for a in &s.addrs {
                    if let Some((ip, len)) = parse_cidr(a) {
                        out.push((n.id, s.name(&name), ip, len));
                    }
                }
            }
        }
    }
    out
}

fn iface_addr(t: &Topology, node: NodeId, ifname: &str) -> Option<(Ipv4Addr, u8)> {
    all_addrs(t)
        .into_iter()
        .find(|a| a.0 == node && a.1 == ifname)
        .map(|a| (a.2, a.3))
}

// ---------------------------------------------------------------- brandvägg

/// Ett paket som en brandväggsregel stoppar.
#[derive(Clone, Debug, PartialEq)]
pub struct FwBlock {
    pub node: NodeId,
    /// Kedjan, t.ex. `forward`.
    pub chain: String,
    /// Regeln som stoppade paketet, eller `policy drop`.
    pub rule: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accept,
    Drop,
}

struct Pkt<'a> {
    /// `None` = ett ping (ICMP), annars (UDP?, målport).
    port: Option<(bool, u16)>,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    iif: &'a str,
    oif: &'a str,
}

fn strip_quotes(s: &str) -> String {
    let mut out = String::new();
    let mut inq = false;
    for c in s.chars() {
        if c == '"' {
            inq = !inq;
            out.push(' ');
        } else if !inq {
            out.push(c);
        }
    }
    out
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"')
}

fn addr_set_matches(spec: &str, ip: Ipv4Addr) -> bool {
    let spec = spec.trim().trim_start_matches('{').trim_end_matches('}');
    spec.split(',').any(|p| {
        let p = p.trim();
        if let Some((n, l)) = parse_cidr(p) {
            in_net(ip, n, l)
        } else {
            p.parse::<Ipv4Addr>().is_ok_and(|a| a == ip)
        }
    })
}

/// Utvärderar en regel (utan kommentar). `None` = ingen verdikt (t.ex. bara `counter`).
fn eval_rule(rule: &str, pkt: &Pkt) -> Option<Option<Verdict>> {
    let text = strip_quotes_keep_names(rule);
    let toks: Vec<&str> = text.split_whitespace().collect();
    let mut i = 0;
    let mut verdict = None;
    let mut matches = true;
    while i < toks.len() {
        let t = toks[i];
        match t {
            "ip" if i + 2 < toks.len() && (toks[i + 1] == "saddr" || toks[i + 1] == "daddr") => {
                let src = toks[i + 1] == "saddr";
                let mut j = i + 2;
                let neg = toks[j] == "!=";
                if neg || toks[j] == "==" {
                    j += 1;
                }
                // Mängder `{ a, b }` kan sträcka sig över flera ord.
                let mut spec = toks.get(j).copied().unwrap_or("").to_string();
                if spec.starts_with('{') {
                    while !spec.ends_with('}') && j + 1 < toks.len() {
                        j += 1;
                        spec.push(' ');
                        spec.push_str(toks[j]);
                    }
                }
                let hit = addr_set_matches(&spec, if src { pkt.src } else { pkt.dst });
                matches &= hit != neg;
                i = j + 1;
            }
            "ip" if i + 2 < toks.len() && toks[i + 1] == "protocol" => {
                matches &= proto_matches(toks[i + 2], pkt.port);
                i += 3;
            }
            "meta" if i + 2 < toks.len() && toks[i + 1] == "l4proto" => {
                matches &= proto_matches(toks[i + 2], pkt.port);
                i += 3;
            }
            "tcp" | "udp" if i + 2 < toks.len() && toks[i + 1] == "dport" => {
                let mut j = i + 2;
                let neg = toks[j] == "!=";
                if neg || toks[j] == "==" {
                    j += 1;
                }
                let mut spec = toks.get(j).copied().unwrap_or("").to_string();
                if spec.starts_with('{') {
                    while !spec.ends_with('}') && j + 1 < toks.len() {
                        j += 1;
                        spec.push_str(toks[j]);
                    }
                }
                matches &= pkt
                    .port
                    .is_some_and(|(udp, p)| udp == (t == "udp") && port_set_matches(&spec, p) != neg);
                i = j + 1;
            }
            "icmp" => {
                // `icmp type echo-request ...`: ping är ICMP.
                matches &= pkt.port.is_none();
                i += 1;
                while i + 1 < toks.len() && matches!(toks[i], "type" | "code") {
                    i += 2;
                }
            }
            "iifname" | "oifname" | "iif" | "oif" if i + 1 < toks.len() => {
                let want = unquote(toks[i + 1]);
                let have = if t.starts_with('i') { pkt.iif } else { pkt.oif };
                matches &= want == have;
                i += 2;
            }
            "ct" if i + 2 < toks.len() && toks[i + 1] == "state" => {
                // Det första paketet i ett flöde är `new`.
                matches &= toks[i + 2].split(',').any(|s| s == "new");
                i += 3;
            }
            "accept" => {
                verdict = Some(Verdict::Accept);
                i += 1;
            }
            "drop" | "reject" => {
                verdict = Some(Verdict::Drop);
                i += 1;
            }
            "counter" | "log" => {
                i += 1;
            }
            _ => {
                // Okänt villkor (portar, protokoll ...): regeln matchar inte.
                matches = false;
                i += 1;
            }
        }
    }
    if matches { Some(verdict) } else { None }
}

fn proto_matches(want: &str, port: Option<(bool, u16)>) -> bool {
    match port {
        None => matches!(want, "icmp" | "1"),
        Some((false, _)) => matches!(want, "tcp" | "6"),
        Some((true, _)) => matches!(want, "udp" | "17"),
    }
}

/// `80`, `8000-8100` eller `{ 80, 443 }`.
fn port_set_matches(spec: &str, port: u16) -> bool {
    spec.trim_start_matches('{')
        .trim_end_matches('}')
        .split(',')
        .any(|p| match p.trim().split_once('-') {
            Some((a, b)) => {
                a.parse::<u16>().is_ok_and(|a| a <= port) && b.parse::<u16>().is_ok_and(|b| port <= b)
            }
            None => p.trim().parse::<u16>() == Ok(port),
        })
}

/// `iifname "eth0"` ska behålla namnet men `comment "..."` ska bort.
fn strip_quotes_keep_names(rule: &str) -> String {
    let rule = match rule.find("comment") {
        Some(p) => &rule[..p],
        None => rule,
    };
    if rule.contains('"') {
        rule.replace('"', "")
    } else {
        rule.to_string()
    }
}

struct Chain {
    name: String,
    hook: String,
    policy: Verdict,
    rules: Vec<String>,
}

/// Plockar ut basekedjor (med hook) ur nft-text. Löst: bara det som behövs här.
fn parse_chains(nft: &str) -> Vec<Chain> {
    let mut chains: Vec<Chain> = Vec::new();
    let mut stack: Vec<Option<usize>> = Vec::new(); // Some(index) = en kedja, None = annat block
    for raw in nft.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let quoted_free = strip_quotes(line);
        // En kedja på en rad: `chain x { ...; ... }`.
        if line.starts_with("chain ") && quoted_free.contains('{') && quoted_free.trim_end().ends_with('}') {
            let name = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let body = &line[line.find('{').unwrap() + 1..line.rfind('}').unwrap()];
            chains.push(Chain {
                name,
                hook: String::new(),
                policy: Verdict::Accept,
                rules: Vec::new(),
            });
            let idx = chains.len() - 1;
            for st in body.split(';') {
                add_chain_stmt(&mut chains[idx], st.trim());
            }
            continue;
        }
        if line == "}" {
            stack.pop();
            continue;
        }
        if quoted_free.trim_end().ends_with('{') {
            if line.starts_with("chain ") {
                let name = line.split_whitespace().nth(1).unwrap_or("").to_string();
                chains.push(Chain {
                    name,
                    hook: String::new(),
                    policy: Verdict::Accept,
                    rules: Vec::new(),
                });
                stack.push(Some(chains.len() - 1));
            } else {
                stack.push(None);
            }
            continue;
        }
        if let Some(Some(idx)) = stack.last().copied() {
            for st in line.split(';') {
                add_chain_stmt(&mut chains[idx], st.trim());
            }
        }
    }
    chains.retain(|c| !c.hook.is_empty());
    chains
}

fn add_chain_stmt(c: &mut Chain, st: &str) {
    if st.is_empty() {
        return;
    }
    if st.starts_with("type ") {
        let toks: Vec<&str> = st.split_whitespace().collect();
        if let Some(p) = toks.iter().position(|t| *t == "hook") {
            c.hook = toks.get(p + 1).unwrap_or(&"").to_string();
        }
        // `policy drop` kan stå på samma rad.
        if let Some(p) = toks.iter().position(|t| *t == "policy") {
            c.policy = if toks.get(p + 1) == Some(&"drop") {
                Verdict::Drop
            } else {
                Verdict::Accept
            };
        }
    } else if let Some(p) = st.strip_prefix("policy ") {
        c.policy = if p.trim() == "drop" {
            Verdict::Drop
        } else {
            Verdict::Accept
        };
    } else {
        c.rules.push(st.to_string());
    }
}

fn chain_verdict(c: &Chain, pkt: &Pkt) -> (Verdict, String) {
    for r in &c.rules {
        if let Some(Some(v)) = eval_rule(r, pkt) {
            return (v, r.clone());
        }
    }
    (
        c.policy,
        format!(
            "policy {}",
            if c.policy == Verdict::Drop {
                "drop"
            } else {
                "accept"
            }
        ),
    )
}

fn node_blocks(t: &Topology, node: NodeId, hook: &str, pkt: &Pkt) -> Option<FwBlock> {
    let n = t.node(node)?;
    for c in parse_chains(&n.ns.nft) {
        if c.hook != hook {
            continue;
        }
        let (v, rule) = chain_verdict(&c, pkt);
        if v == Verdict::Drop {
            return Some(FwBlock {
                node,
                chain: c.name,
                rule,
            });
        }
    }
    None
}

/// Stoppar en brandväggsregel (i modellen) ett ping från `hops[0].node` på vägen `hops`?
fn firewall_on_path(
    t: &Topology,
    hops: &[Hop],
    to_node: Option<NodeId>,
    dst: Ipv4Addr,
    port: Option<(bool, u16)>,
) -> Option<FwBlock> {
    let first = hops.first()?;
    let src = iface_addr(t, first.node, &first.out_iface)
        .map(|a| a.0)
        .or_else(|| all_addrs(t).into_iter().find(|a| a.0 == first.node).map(|a| a.2))
        // En DHCP-klient har ingen adress i ritningen: regler utan avsändare gäller ändå.
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    for (i, h) in hops.iter().enumerate().skip(1) {
        let last = i + 1 == hops.len();
        let to_here = last && to_node == Some(h.node);
        let pkt = Pkt {
            port,
            src,
            dst,
            iif: &h.in_iface,
            oif: &h.out_iface,
        };
        let hook = if to_here { "input" } else { "forward" };
        if let Some(b) = node_blocks(t, h.node, hook, &pkt) {
            return Some(b);
        }
    }
    None
}

/// Stoppar en brandväggsregel ett ping från `from` till `to` (nodnamn eller adress)?
/// Svarsvägen räknas som tillåten (`ct state established`).
pub fn firewall_block(t: &Topology, from: NodeId, to: &str) -> Option<FwBlock> {
    let tr = pathtrace::trace(t, from, to, None).ok()?;
    let dst: Ipv4Addr = tr.to_ip.parse().ok()?;
    firewall_on_path(t, &tr.hops, tr.to_node, dst, None)
}

/// Når `from` fram till `to` (modellen, inklusive brandvägg)? `to` är en adress, ett nodnamn eller
/// ett DNS-namn som `from` slår upp (`resolve_name`).
pub fn reaches(t: &Topology, from: NodeId, to: &str) -> bool {
    let resolved;
    let to = if pathtrace::resolve_target(t, to).is_ok() {
        to
    } else if let Some(ip) = resolve_name(t, from, to) {
        resolved = ip.to_string();
        &resolved
    } else {
        return false;
    };
    let Ok(tr) = pathtrace::trace(t, from, to, None) else {
        return false;
    };
    if tr.outcome != Outcome::Reached {
        return false;
    }
    let Ok(dst) = tr.to_ip.parse::<Ipv4Addr>() else {
        return false;
    };
    firewall_on_path(t, &tr.hops, tr.to_node, dst, None).is_none()
}

/// Går det att ansluta från `from` till port `port` (UDP om `udp`) på `to`? Målet måste ha en
/// tjänst som lyssnar där (eller vidarebefordra porten till en som har det), och vägen får inte
/// stoppas av zonregler eller nft. Vägen följs som ett ping utan zonbrandväggarna, och zonerna
/// och nft prövas sedan med porten.
pub fn reaches_port(t: &Topology, from: NodeId, to: &str, udp: bool, port: u16) -> bool {
    reaches_port_hops(t, from, to, udp, port, 3)
}

/// `left` begränsar hur många portvidarebefordringar som följs efter varandra.
fn reaches_port_hops(t: &Topology, from: NodeId, to: &str, udp: bool, port: u16, left: u8) -> bool {
    let resolved;
    let to = if pathtrace::resolve_target(t, to).is_ok() {
        to
    } else if let Some(ip) = resolve_name(t, from, to) {
        resolved = ip.to_string();
        &resolved
    } else {
        return false;
    };
    let mut open = t.clone();
    for n in &mut open.nodes {
        n.ns.firewall_zones.clear();
        n.ns.firewall_rules.clear();
    }
    // Med trafiken utskriven prövas access-listorna mot porten, inte mot ett ping.
    let kind = if udp { "udp" } else { "tcp" };
    let Ok(tr) = pathtrace::trace(&open, from, &format!("{to} {kind}/{port}"), None) else {
        return false;
    };
    let (Outcome::Reached, Some(dst_node), Ok(dst)) = (tr.outcome, tr.to_node, tr.to_ip.parse::<Ipv4Addr>())
    else {
        return false;
    };
    let src = all_addrs(t).into_iter().find(|a| a.0 == from).map(|a| a.2);
    let proto = if udp {
        crate::model::FirewallProto::Udp
    } else {
        crate::model::FirewallProto::Tcp
    };
    for h in tr.hops.iter().skip(1) {
        let (Some(n), Some(src)) = (t.node(h.node), src) else {
            continue;
        };
        if h.node != dst_node
            && !h.out_iface.is_empty()
            && crate::firewall::decide(n, &h.in_iface, &h.out_iface, src.into(), dst.into(), proto, port)
                .is_some_and(|v| v.action != crate::model::FirewallAction::Allow)
        {
            return false;
        }
    }
    if firewall_on_path(t, &tr.hops, tr.to_node, dst, Some((udp, port))).is_some() {
        return false;
    }
    let Some(n) = t.node(dst_node) else {
        return false;
    };
    if listens(n, udp, port) {
        return true;
    }
    n.ns.forwards.iter().any(|f| {
        let udp_ok = (f.proto == crate::model::ForwardProto::Udp) == udp;
        udp_ok
            && f.external == port
            && left > 0
            && reaches_port_hops(t, dst_node, f.to.trim(), udp, f.port(), left - 1)
    })
}

/// Har enheten en tjänst som lyssnar på porten?
fn listens(n: &crate::model::Node, udp: bool, port: u16) -> bool {
    use crate::model::ServiceKind as K;
    (!udp && crate::modbus::listens(n, port))
        || n.ns.services.iter().any(|s| {
            let own = if s.port == 0 { s.kind.port() } else { s.port };
            let proto_ok = match s.kind {
                K::Dns => true,
                K::Ntp | K::Snmp | K::Radius | K::Vpn | K::FlowCollector => udp,
                K::Syslog | K::Siem => true,
                _ => !udp,
            };
            // E-postservern svarar på IMAP också.
            proto_ok
                && (own == port
                    || (s.kind == K::Mail && port == 143)
                    || (s.kind == K::FlowCollector && port == crate::flode::SFLOW_PORT)
                    || (crate::webcert::enabled(s) && port == crate::webcert::HTTPS_PORT))
        })
}

/// Som `reaches`, men ett DNS-namn måste också ge adressen `expect` (adressen i det fungerande nätet),
/// så att en post som pekar på en annan dator inte räknas som rättad.
fn reaches_expected(t: &Topology, from: NodeId, to: &str, expect: Option<Ipv4Addr>) -> bool {
    match expect {
        Some(ip) => resolve_name(t, from, to) == Some(ip) && reaches(t, from, &ip.to_string()),
        None => reaches(t, from, to),
    }
}

/// Adressen som uppdragets mål ska ge i det fungerande nätet, när målet är ett DNS-namn.
fn expected_ip(base: &Topology, from: NodeId, dest: &str) -> Option<Ipv4Addr> {
    if dest.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    resolve_name(base, from, dest)
}

// ---------------------------------------------------------------- DNS

/// Namnet utan versaler och utan punkt sist.
fn dns_clean(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Det fullständiga namnet för en post i en zon: `www` i `foretag.se` är `www.foretag.se`.
fn record_fqdn(zone: &str, name: &str) -> String {
    let (zone, name) = (dns_clean(zone), dns_clean(name));
    if name.is_empty() || name == "@" {
        zone
    } else {
        format!("{name}.{zone}")
    }
}

/// Slår upp `name` som datorn `from` gör det: genom namnservrarna i dess `resolv.conf`, i ordning.
/// En namnserver som inte är en DNS-server i nätet eller som `from` inte når räknas som att den
/// inte svarar, och nästa provas. Den första som svarar avgör: finns zonen men inte posten får
/// namnet inget svar. Bara A-poster (och CNAME till en A-post i samma zon) följs.
pub fn resolve_name(t: &Topology, from: NodeId, name: &str) -> Option<Ipv4Addr> {
    let name = dns_clean(name);
    if name.is_empty() {
        return None;
    }
    let addrs = all_addrs(t);
    let asker = t.node(from)?;
    for ns in &asker.ns.nameservers {
        let Ok(ip) = ns.trim().parse::<Ipv4Addr>() else {
            continue;
        };
        // Krypterade frågor går bara till en server som svarar på det sättet.
        if !asker.ns.dns_via.is_plain() && !crate::kryptdns::answers(t, ip.into(), asker.ns.dns_via) {
            continue;
        }
        let Some(server) = addrs.iter().find(|a| a.2 == ip).and_then(|a| t.node(a.0)) else {
            continue;
        };
        let dns: Vec<_> = server
            .ns
            .services
            .iter()
            .filter(|s| s.kind == crate::model::ServiceKind::Dns)
            .collect();
        if dns.is_empty() || (server.id != from && !reaches(t, from, &ip.to_string())) {
            continue;
        }
        // Den längsta zonen som namnet hör till.
        let zone = dns
            .iter()
            .flat_map(|s| &s.zones)
            .filter(|z| {
                let zn = dns_clean(&z.name);
                !zn.is_empty() && (name == zn || name.ends_with(&format!(".{zn}")))
            })
            .max_by_key(|z| z.name.len());
        let zone = zone?;
        let mut want = name.clone();
        for _ in 0..4 {
            let r = zone.records.iter().find(|r| {
                matches!(
                    r.kind,
                    crate::model::DnsRecordKind::A | crate::model::DnsRecordKind::Cname
                ) && record_fqdn(&zone.name, &r.name) == want
            })?;
            if r.kind == crate::model::DnsRecordKind::A {
                return r.value.trim().parse().ok();
            }
            want = if r.value.trim().ends_with('.') || r.value.contains('.') {
                dns_clean(&r.value)
            } else {
                record_fqdn(&zone.name, &r.value)
            };
        }
        return None;
    }
    None
}

// ---------------------------------------------------------------- generatorn

/// Datorer med en adress: (id, namn, adress).
fn endpoints(t: &Topology) -> Vec<(NodeId, String, String)> {
    let addrs = all_addrs(t);
    t.nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Pc)
        .filter_map(|n| {
            let a = addrs.iter().find(|a| a.0 == n.id)?;
            Some((n.id, n.name.clone(), a.2.to_string()))
        })
        .collect()
}

pub(crate) fn reach_pairs(base: &Topology) -> Vec<(NodeId, NodeId)> {
    let eps = endpoints(base);
    let mut out = Vec::new();
    for a in &eps {
        for b in &eps {
            if a.0 != b.0 && reaches(base, a.0, &b.2) {
                out.push((a.0, b.0));
            }
        }
    }
    out
}

pub(crate) fn error_messages(t: &Topology) -> BTreeSet<String> {
    validate::validate(t)
        .into_iter()
        .filter(|p| p.severity == validate::Severity::Error)
        .map(|p| p.message)
        .collect()
}

/// Fel i `cur` som inte fanns i `base`.
fn new_errors(base: &BTreeSet<String>, cur: &Topology) -> Vec<String> {
    error_messages(cur)
        .into_iter()
        .filter(|m| !base.contains(m))
        .collect()
}

/// Ett möjligt fel: det trasiga nätet, de två sista ledtrådarna och lösningen.
pub(crate) struct Cand {
    pub(crate) broken: Topology,
    /// Ledtråd 2 (vilken typ av inställning), och 3 (nästan svaret).
    pub(crate) h2: String,
    pub(crate) h3: String,
    pub(crate) solution: String,
    /// Fel som bara fungerar för ett visst par (brandvägg).
    pair: Option<(NodeId, NodeId)>,
    /// Målet som uppdraget visar i stället för måldatorns adress: ett namn (DNS-fel).
    target: Option<String>,
}

fn iface_ends(t: &Topology) -> Vec<(usize, bool)> {
    let mut v = Vec::new();
    for i in 0..t.links.len() {
        v.push((i, false));
        v.push((i, true));
    }
    v
}

fn end_of(t: &Topology, (li, b): (usize, bool)) -> (NodeId, &crate::model::Iface) {
    let l = &t.links[li];
    if b {
        (l.b.node, &l.b.iface)
    } else {
        (l.a.node, &l.a.iface)
    }
}

fn end_mut(t: &mut Topology, (li, b): (usize, bool)) -> &mut crate::model::Iface {
    let l = &mut t.links[li];
    if b { &mut l.b.iface } else { &mut l.a.iface }
}

fn node_name(t: &Topology, id: NodeId) -> String {
    t.node(id).map(|n| n.name.clone()).unwrap_or_default()
}

fn vlan_text(m: &VlanMode) -> String {
    match m {
        VlanMode::None => "ingen tagg".into(),
        VlanMode::Access(v) => format!("accessport i VLAN {v}"),
        VlanMode::Trunk(ids) => format!(
            "trunk för VLAN {}",
            ids.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
        ),
    }
}

fn vlan_cands(t: &Topology) -> Vec<Cand> {
    let mut vids: BTreeSet<u16> = BTreeSet::new();
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            match &ep.iface.vlan {
                VlanMode::Access(v) => {
                    vids.insert(*v);
                }
                VlanMode::Trunk(ids) => vids.extend(ids.iter().copied()),
                VlanMode::None => {}
            }
            vids.extend(ep.iface.vlans.iter().map(|s| s.vid));
        }
    }
    let mut out = Vec::new();
    for e in iface_ends(t) {
        let (nid, iface) = end_of(t, e);
        let owner = node_name(t, nid);
        match &iface.vlan {
            VlanMode::Access(v) => {
                let mut others: Vec<u16> = vids.iter().copied().filter(|x| x != v).collect();
                if others.is_empty() {
                    others.push(v + 10);
                }
                for w in others {
                    let mut b = t.clone();
                    end_mut(&mut b, e).vlan = VlanMode::Access(w);
                    out.push(Cand {
                        broken: b,
                        h2: format!("Titta på VLAN-inställningen på portarna i {owner}."),
                        h3: format!(
                            "Porten {} på {owner} sitter i VLAN {w}, men ska sitta i VLAN {v}.",
                            iface.name
                        ),
                        solution: format!(
                            "Sätt porten {} på {owner} till accessport i VLAN {v} (den stod i VLAN {w}).",
                            iface.name
                        ),
                        pair: None,
                        target: None,
                    });
                }
            }
            VlanMode::Trunk(ids) if ids.len() > 1 => {
                for (k, gone) in ids.iter().enumerate() {
                    let mut b = t.clone();
                    let mut rest = ids.clone();
                    rest.remove(k);
                    end_mut(&mut b, e).vlan = VlanMode::Trunk(rest);
                    out.push(Cand {
                        broken: b,
                        h2: format!("Titta på vilka VLAN trunkarna släpper igenom i {owner}."),
                        h3: format!("Trunken {} på {owner} bär inte VLAN {gone}.", iface.name),
                        solution: format!("Lägg till VLAN {gone} bland de tillåtna VLAN:en på trunken {} i {owner} (nu: {}).", iface.name, vlan_text(&VlanMode::Trunk(ids.iter().copied().filter(|x| x != gone).collect()))),
                        pair: None,
                        target: None,
                    });
                }
            }
            _ => {}
        }
        // Router på en pinne: fel VLAN-id på ett undergränssnitt.
        for (k, s) in iface.vlans.iter().enumerate() {
            let wrong = (s.vid + 1..)
                .find(|x| !iface.vlans.iter().any(|y| y.vid == *x))
                .unwrap_or(s.vid + 1);
            let mut b = t.clone();
            end_mut(&mut b, e).vlans[k] = SubIface {
                down: false,
                vid: wrong,
                addrs: s.addrs.clone(),
                mtu: s.mtu,
                vrf: String::new(),
            };
            out.push(Cand {
                broken: b,
                h2: format!("Titta på undergränssnitten (VLAN-id) på {owner}."),
                h3: format!(
                    "Undergränssnittet {} på {owner} har VLAN-id {wrong}, men ska ha {}.",
                    s.name(&iface.name),
                    s.vid
                ),
                solution: format!(
                    "Ändra VLAN-id på undergränssnittet {}.{wrong} i {owner} till {}.",
                    iface.name, s.vid
                ),
                pair: None,
                target: None,
            });
        }
    }
    out
}

fn mask_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for e in iface_ends(t) {
        let (nid, iface) = end_of(t, e);
        let Some(n) = t.node(nid) else { continue };
        if !n.is_l3() {
            continue;
        }
        let nm = n.name.clone();
        let mut push = |b: Topology, ifname: String, old: &str, new: &str| {
            let (_, len) = parse_cidr(old).unwrap_or((Ipv4Addr::UNSPECIFIED, 24));
            out.push(Cand {
                broken: b,
                h2: format!("Jämför adresserna och nätmaskerna på datorerna i samma nät. Titta på {nm}."),
                h3: format!(
                    "{nm} har {new} på {ifname}, men prefixet ska vara /{len} (som grannarna i nätet)."
                ),
                solution: format!("Ändra {new} på {ifname} i {nm} till {old}."),
                pair: None,
                target: None,
            });
        };
        for (k, a) in iface.addrs.iter().enumerate() {
            let Some((ip, len)) = parse_cidr(a) else { continue };
            for new_len in [len + 2, len + 4, len.saturating_sub(8)] {
                if new_len == len || !(8..=30).contains(&new_len) {
                    continue;
                }
                let mut b = t.clone();
                let new = format!("{ip}/{new_len}");
                end_mut(&mut b, e).addrs[k] = new.clone();
                push(b, iface.name.clone(), a, &new);
            }
        }
        for (si, s) in iface.vlans.iter().enumerate() {
            for (k, a) in s.addrs.iter().enumerate() {
                let Some((ip, len)) = parse_cidr(a) else { continue };
                let new_len = len + 2;
                if new_len > 30 {
                    continue;
                }
                let mut b = t.clone();
                let new = format!("{ip}/{new_len}");
                end_mut(&mut b, e).vlans[si].addrs[k] = new.clone();
                push(b, s.name(&iface.name), a, &new);
            }
        }
    }
    out
}

fn route_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for n in &t.nodes {
        if !n.is_l3() {
            continue;
        }
        if !n.ns.gateway.trim().is_empty() {
            let mut b = t.clone();
            b.node_mut(n.id).unwrap().ns.gateway.clear();
            out.push(Cand {
                broken: b,
                h2: format!(
                    "Titta på hur {} vet vart den ska skicka trafik till andra nät.",
                    n.name
                ),
                h3: format!(
                    "{} saknar standardgateway. Den ska vara {}.",
                    n.name,
                    n.ns.gateway.trim()
                ),
                solution: format!(
                    "Sätt standardgatewayen på {} till {}.",
                    n.name,
                    n.ns.gateway.trim()
                ),
                pair: None,
                target: None,
            });
        }
        for (k, r) in n.ns.routes.iter().enumerate() {
            let mut b = t.clone();
            b.node_mut(n.id).unwrap().ns.routes.remove(k);
            out.push(Cand {
                broken: b,
                h2: format!("Titta på routingtabellen i {}.", n.name),
                h3: format!(
                    "{} saknar rutten till {} (via {}).",
                    n.name,
                    r.dest,
                    if r.via.is_empty() { &r.dev } else { &r.via }
                ),
                solution: format!(
                    "Lägg till rutten {} via {} i {}.",
                    r.dest,
                    if r.via.is_empty() { &r.dev } else { &r.via },
                    n.name
                ),
                pair: None,
                target: None,
            });
        }
    }
    out
}

/// Fel gateway: en oanvänd adress i rätt nät, eller en adress i fel nät.
fn gateway_cands(t: &Topology) -> Vec<Cand> {
    let addrs = all_addrs(t);
    let used: BTreeSet<Ipv4Addr> = addrs.iter().map(|a| a.2).collect();
    let mut out = Vec::new();
    let wrongs = |g: Ipv4Addr| -> Vec<Ipv4Addr> {
        let mut v = Vec::new();
        // Samma nät som gatewayen, men en adress ingen har.
        if let Some(&(_, _, _, len)) = addrs.iter().find(|a| in_net(g, a.2, a.3)) {
            let net = u32::from(g) & mask(len);
            let bcast = net | !mask(len);
            if let Some(h) = (net + 1..bcast)
                .rev()
                .map(Ipv4Addr::from)
                .find(|h| !used.contains(h) && *h != g)
            {
                v.push(h);
            }
        }
        // Skrivfel i tredje oktetten.
        let o = g.octets();
        let alt = Ipv4Addr::new(o[0], o[1], o[2].wrapping_add(1), o[3]);
        if !used.contains(&alt) {
            v.push(alt);
        }
        v
    };
    for n in &t.nodes {
        if !n.is_l3() {
            continue;
        }
        if let Ok(g) = n.ns.gateway.trim().parse::<Ipv4Addr>() {
            for w in wrongs(g) {
                let mut b = t.clone();
                b.node_mut(n.id).unwrap().ns.gateway = w.to_string();
                out.push(Cand {
                    broken: b,
                    h2: format!(
                        "Kontrollera att standardgatewayen på {} är en adress som finns i datorns eget nät.",
                        n.name
                    ),
                    h3: format!(
                        "{} har standardgateway {w}, men routern har adressen {g}.",
                        n.name
                    ),
                    solution: format!("Sätt standardgatewayen på {} till {g} (den stod på {w}).", n.name),
                    pair: None,
                    target: None,
                });
            }
        }
        for (k, r) in n.ns.routes.iter().enumerate() {
            if let Ok(g) = r.via.trim().parse::<Ipv4Addr>() {
                for w in wrongs(g) {
                    let mut b = t.clone();
                    b.node_mut(n.id).unwrap().ns.routes[k].via = w.to_string();
                    out.push(Cand {
                        broken: b,
                        h2: format!("Titta på nästa hopp (via) i rutterna i {}.", n.name),
                        h3: format!(
                            "Rutten {} i {} går via {w}, men nästa hopp ska vara {g}.",
                            r.dest, n.name
                        ),
                        solution: format!(
                            "Ändra nästa hopp för {} i {} till {g} (den stod på {w}).",
                            r.dest, n.name
                        ),
                        pair: None,
                        target: None,
                    });
                }
            }
        }
    }
    out
}

fn vxlan_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let host_vx = n.kind == NodeKind::Host;
        let list = if host_vx { &n.ns.vxlans } else { &n.switch.vxlans };
        for (k, v) in list.iter().enumerate() {
            let set = |t2: &mut Topology, f: &dyn Fn(&mut crate::model::Vxlan)| {
                let node = t2.node_mut(n.id).unwrap();
                let l = if host_vx {
                    &mut node.ns.vxlans
                } else {
                    &mut node.switch.vxlans
                };
                f(&mut l[k]);
            };
            let mut b = t.clone();
            set(&mut b, &|x| x.vni += 1);
            out.push(Cand {
                broken: b,
                h2: "Titta på tunnelinställningarna (VXLAN) i båda ändar.".into(),
                h3: format!(
                    "Tunneln {} i {} har VNI {}, men andra änden använder {}.",
                    v.name,
                    n.name,
                    v.vni + 1,
                    v.vni
                ),
                solution: format!(
                    "Sätt VNI på {} i {} till {} (det var {}).",
                    v.name,
                    n.name,
                    v.vni,
                    v.vni + 1
                ),
                pair: None,
                target: None,
            });
            if let Ok(r) = v.remote.trim().parse::<Ipv4Addr>() {
                let wrong = Ipv4Addr::from(u32::from(r).wrapping_add(8));
                let mut b = t.clone();
                set(&mut b, &|x| x.remote = wrong.to_string());
                out.push(Cand {
                    broken: b,
                    h2: "Kontrollera att tunnelns remote-adress är den andra värdens adress i underlay."
                        .into(),
                    h3: format!(
                        "Tunneln {} i {} pekar på {wrong}, men andra värden har {r}.",
                        v.name, n.name
                    ),
                    solution: format!(
                        "Sätt remote på {} i {} till {r} (det var {wrong}).",
                        v.name, n.name
                    ),
                    pair: None,
                    target: None,
                });
            }
        }
    }
    out
}

fn down_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for e in iface_ends(t) {
        let (nid, iface) = end_of(t, e);
        if !iface.up {
            continue;
        }
        let nm = node_name(t, nid);
        let mut b = t.clone();
        end_mut(&mut b, e).up = false;
        out.push(Cand {
            broken: b,
            h2: "Titta på om alla gränssnitt på vägen är påslagna.".into(),
            h3: format!("Gränssnittet {} på {nm} är avstängt.", iface.name),
            solution: format!("Slå på gränssnittet {} på {nm}.", iface.name),
            pair: None,
            target: None,
        });
    }
    out
}

fn forwarding_cands(t: &Topology) -> Vec<Cand> {
    t.nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Router && n.ns.forwarding)
        .map(|n| {
            let mut b = t.clone();
            b.node_mut(n.id).unwrap().ns.forwarding = false;
            Cand {
                broken: b,
                h2: "Titta på inställningarna för routrarna på vägen.".into(),
                h3: format!("{} vidarebefordrar inte paket (ip_forward är av).", n.name),
                solution: format!("Slå på vidarebefordran (ip_forward) i routern {}.", n.name),
                pair: None,
                target: None,
            }
        })
        .collect()
}

/// En loop utan spanning tree: antingen stängs STP av i en ring som har det,
/// eller så kopplas en kabel för mycket mellan två switchar utan STP.
fn loop_cands(t: &Topology) -> Vec<Cand> {
    if !crate::stp::unprotected_loops(t).is_empty() {
        return Vec::new();
    }
    let cand = |broken: Topology, h3: String, solution: String| Cand {
        broken,
        h2: "Titta på hur switcharna är kopplade till varandra, och om de kör spanning tree.".into(),
        h3,
        solution,
        pair: None,
        target: None,
    };
    let mut out = Vec::new();

    // Ringar som finns redan, och hålls ihop av STP.
    let mut off = t.clone();
    for n in off.nodes.iter_mut().filter(|n| n.kind.is_switch()) {
        n.switch.stp = false;
    }
    let ring = crate::stp::unprotected_loops(&off);
    if !ring.is_empty() {
        let names: Vec<String> = crate::stp::switches_of(&off, &ring)
            .into_iter()
            .map(|n| node_name(t, n))
            .collect();
        let names = names.join(", ");
        let mut b = t.clone();
        for n in b.nodes.iter_mut() {
            if crate::stp::switches_of(&off, &ring).contains(&n.id) {
                n.switch.stp = false;
            }
        }
        out.push(cand(
            b,
            format!("Spanning tree är avstängt på {names}, som sitter i en ring."),
            format!("Slå på spanning tree på switcharna {names} (eller ta bort en av kablarna i ringen)."),
        ));
    }

    // En extra kabel mellan två switchar.
    for l in &t.links {
        let (Some(a), Some(b)) = (t.node(l.a.node), t.node(l.b.node)) else {
            continue;
        };
        if !a.kind.is_switch() || !b.kind.is_switch() || a.id == b.id || l.bond.is_some() {
            continue;
        }
        let mut broken = t.clone();
        for id in [a.id, b.id] {
            broken.node_mut(id).unwrap().switch.stp = false;
        }
        let new = broken.add_link(a.id, b.id);
        if let Some(x) = broken.link_mut(new) {
            x.a.iface.vlan = l.a.iface.vlan.clone();
            x.b.iface.vlan = l.b.iface.vlan.clone();
            x.a.iface.native_vlan = l.a.iface.native_vlan;
            x.b.iface.native_vlan = l.b.iface.native_vlan;
        }
        let ports = broken
            .link(new)
            .map(|x| format!("{} och {}", x.a.iface.name, x.b.iface.name))
            .unwrap_or_default();
        out.push(cand(
            broken,
            format!("Det går två kablar mellan {} och {}.", a.name, b.name),
            format!(
                "Ta bort den extra kabeln mellan {} och {} ({ports}), eller slå på spanning tree på dem.",
                a.name, b.name
            ),
        ));
    }
    out
}

/// Fel NAT: routern maskerar ut genom fel gränssnitt, eller inte alls.
fn nat_cands(t: &Topology) -> Vec<Cand> {
    let addrs = all_addrs(t);
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| n.kind == NodeKind::Router) {
        let wan = n.ns.nat_iface.trim().to_string();
        if wan.is_empty() {
            continue;
        }
        let nm = &n.name;
        let h2 = format!("Titta på NAT-inställningen (vilket gränssnitt som maskerar) i {nm}.");
        let mut others: Vec<&str> = addrs
            .iter()
            .filter(|a| a.0 == n.id && a.1 != wan)
            .map(|a| a.1.as_str())
            .collect();
        others.dedup();
        for other in others {
            let mut b = t.clone();
            b.node_mut(n.id).unwrap().ns.nat_iface = other.to_string();
            out.push(Cand {
                broken: b,
                h2: h2.clone(),
                h3: format!(
                    "{nm} maskerar ut genom {other}, men det är {wan} som leder mot det yttre nätet."
                ),
                solution: format!(
                    "Sätt NAT-gränssnittet (maskera ut genom) i {nm} till {wan} (det stod på {other})."
                ),
                pair: None,
                target: None,
            });
        }
        // Ingen NAT alls. Standardbrandväggen kräver NAT, så den slås av med.
        let mut b = t.clone();
        let bn = b.node_mut(n.id).unwrap();
        bn.ns.nat_iface.clear();
        bn.ns.firewall = false;
        bn.ns.nat66 = false;
        out.push(Cand {
            broken: b,
            h2,
            h3: format!("{nm} saknar NAT. Trafiken ut genom {wan} behåller sin privata avsändaradress."),
            solution: format!("Slå på NAT (maskera ut genom {wan}) i {nm}."),
            pair: None,
            target: None,
        });
    }
    out
}

/// Posterna i zon `zi` i tjänst `si` på noden `id`.
fn dns_records(t: &mut Topology, id: NodeId, (si, zi): (usize, usize)) -> &mut Vec<crate::model::DnsRecord> {
    &mut t.node_mut(id).unwrap().ns.services[si].zones[zi].records
}

/// Fel DNS: en A-post som pekar fel eller saknas, eller en klient med fel namnserver.
fn dns_cands(t: &Topology) -> Vec<Cand> {
    let eps = endpoints(t);
    let used: BTreeSet<Ipv4Addr> = all_addrs(t).iter().map(|a| a.2).collect();
    // En oanvänd adress i samma nät som `ip`.
    let unused_near = |ip: Ipv4Addr| -> Option<Ipv4Addr> {
        let o = ip.octets();
        (200..250u8)
            .rev()
            .map(|h| Ipv4Addr::new(o[0], o[1], o[2], h))
            .find(|a| !used.contains(a))
    };
    let mut out = Vec::new();
    for (client, cname, _) in &eps {
        let Some(c) = t.node(*client) else { continue };
        for (ns_k, ns) in c.ns.nameservers.iter().enumerate() {
            let Ok(ns_ip) = ns.trim().parse::<Ipv4Addr>() else {
                continue;
            };
            // Namnservern, och posterna den svarar för.
            let Some(server) = all_addrs(t)
                .iter()
                .find(|a| a.2 == ns_ip)
                .and_then(|a| t.node(a.0))
            else {
                continue;
            };
            for (si, svc) in server.ns.services.iter().enumerate() {
                for (zi, z) in svc.zones.iter().enumerate() {
                    for (ri, r) in z.records.iter().enumerate() {
                        if r.kind != crate::model::DnsRecordKind::A {
                            continue;
                        }
                        let Ok(ip) = r.value.trim().parse::<Ipv4Addr>() else {
                            continue;
                        };
                        let Some((b, bname, _)) = eps.iter().find(|e| e.2 == ip.to_string()) else {
                            continue;
                        };
                        let fqdn = record_fqdn(&z.name, &r.name);
                        if b == client
                            || svc.kind != crate::model::ServiceKind::Dns
                            || ns_k != 0
                            || resolve_name(t, *client, &fqdn) != Some(ip)
                            || !reaches(t, *client, &ip.to_string())
                        {
                            continue;
                        }
                        let sn = &server.name;
                        let h2 = format!(
                            "Titta på vad namnet {fqdn} svarar med på {cname}: vilken DNS-server frågar den och vad står i zonen?"
                        );
                        let (sid, sn_) = (server.id, (si, zi));
                        if let Some(wrong) = unused_near(ip) {
                            let mut br = t.clone();
                            dns_records(&mut br, sid, sn_)[ri].value = wrong.to_string();
                            out.push(Cand {
                                broken: br,
                                h2: h2.clone(),
                                h3: format!("A-posten {} i zonen {} på {sn} pekar på {wrong}, men {bname} har adressen {ip}.", r.name, z.name),
                                solution: format!("Ändra A-posten {} i zonen {} på {sn} till {ip} (den pekade på {wrong}).", r.name, z.name),
                                pair: Some((*client, *b)),
                                target: Some(fqdn.clone()),
                            });
                        }
                        let mut br = t.clone();
                        dns_records(&mut br, sid, sn_).remove(ri);
                        out.push(Cand {
                            broken: br,
                            h2: h2.clone(),
                            h3: format!(
                                "Zonen {} på {sn} saknar A-posten {} (som ska peka på {ip}).",
                                z.name, r.name
                            ),
                            solution: format!(
                                "Lägg till A-posten {} med adressen {ip} i zonen {} på {sn}.",
                                r.name, z.name
                            ),
                            pair: Some((*client, *b)),
                            target: Some(fqdn.clone()),
                        });
                        if let Some(wrong) = unused_near(ns_ip) {
                            let mut br = t.clone();
                            br.node_mut(*client).unwrap().ns.nameservers[ns_k] = wrong.to_string();
                            out.push(Cand {
                                broken: br,
                                h2: format!("Titta på vilken namnserver {cname} använder (nameservers i nodens resolv.conf)."),
                                h3: format!("{cname} frågar namnservern {wrong}, men DNS-servern {sn} har adressen {ns_ip}."),
                                solution: format!("Sätt namnservern i {cname} till {ns_ip} (den stod på {wrong})."),
                                pair: Some((*client, *b)),
                                target: Some(fqdn),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

fn firewall_cands(t: &Topology, pairs: &[(NodeId, NodeId)], rng: &mut Rng) -> Vec<Cand> {
    let eps = endpoints(t);
    let ip_of = |id: NodeId| {
        eps.iter()
            .find(|e| e.0 == id)
            .map(|e| e.2.clone())
            .unwrap_or_default()
    };
    let mut order: Vec<usize> = (0..pairs.len()).collect();
    rng.shuffle(&mut order);
    let mut out = Vec::new();
    for &pi in order.iter().take(8) {
        let (a, b) = pairs[pi];
        let dst_ip = ip_of(b);
        let Ok(tr) = pathtrace::trace(t, a, &dst_ip, None) else {
            continue;
        };
        let Some(h0) = tr.hops.first() else { continue };
        let Some((src, src_len)) = iface_addr(t, a, &h0.out_iface) else {
            continue;
        };
        let src_net = Ipv4Addr::from(u32::from(src) & mask(src_len));
        // Noderna paketet passerar: routrar (forward) och till sist målet (input).
        let mut spots: Vec<(NodeId, &str)> = Vec::new();
        for (i, h) in tr.hops.iter().enumerate().skip(1) {
            let last = i + 1 == tr.hops.len();
            if last && h.node == b {
                spots.push((b, "input"));
            } else if t.node(h.node).is_some_and(|n| n.kind == NodeKind::Router) {
                spots.push((h.node, "forward"));
            }
        }
        // Zonbrandväggar (Brandvägg) på vägen: ta bort en tillåt-regel, eller lägg en nekande regel först.
        for h in tr.hops.iter().skip(1) {
            let Some(fw) = t.node(h.node).filter(|n| !n.ns.firewall_zones.is_empty()) else {
                continue;
            };
            let nm = &fw.name;
            let h2 = format!("Titta på zonerna och reglerna i brandväggen {nm}.");
            for (k, r) in fw.ns.firewall_rules.iter().enumerate() {
                if r.action != crate::model::FirewallAction::Allow {
                    continue;
                }
                let text = crate::firewall::describe(r, k + 1);
                let mut br = t.clone();
                br.node_mut(fw.id).unwrap().ns.firewall_rules.remove(k);
                out.push(Cand {
                    broken: br,
                    h2: h2.clone(),
                    h3: format!("{nm} saknar en tillåt-regel som släpper igenom trafiken från {} till {dst_ip}. Den togs bort: {text}.", node_name(t, a)),
                    solution: format!("Lägg till regeln \"{text}\" i brandväggen {nm}."),
                    pair: Some((a, b)),
                    target: None,
                });
            }
            let zone_of = |iface: &str| {
                fw.ns
                    .firewall_zones
                    .iter()
                    .find(|z| z.ifaces.iter().any(|i| i == iface))
                    .map(|z| z.name.clone())
            };
            if let (Some(zin), Some(zout)) = (zone_of(&h.in_iface), zone_of(&h.out_iface)) {
                let mut br = t.clone();
                br.node_mut(fw.id).unwrap().ns.firewall_rules.insert(
                    0,
                    crate::model::FirewallRule {
                        in_zone: zin.clone(),
                        out_zone: zout.clone(),
                        action: crate::model::FirewallAction::Deny,
                        ..crate::model::FirewallRule::default()
                    },
                );
                out.push(Cand {
                    broken: br,
                    h2: h2.clone(),
                    h3: format!("Regel 1 i {nm} nekar all trafik från zonen {zin} till zonen {zout}, före de tillåtande reglerna."),
                    solution: format!("Ta bort regel 1 i brandväggen {nm} (den nekar trafik från {zin} till {zout}), eller flytta den efter de tillåtande reglerna."),
                    pair: Some((a, b)),
                    target: None,
                });
            }
        }
        for (node, hook) in spots {
            // En zonbrandvägg får sina fel i zonerna och reglerna (ovan), inte i en fri nft-tabell.
            if t.node(node).is_some_and(|n| !n.ns.firewall_zones.is_empty()) {
                continue;
            }
            let nm = node_name(t, node);
            let variants = [
                format!("ip saddr {src} ip daddr {dst_ip} drop"),
                format!("ip protocol icmp ip daddr {dst_ip} drop"),
                format!("ip saddr {src_net}/{src_len} ip daddr {dst_ip} drop"),
            ];
            for rule in variants {
                let mut br = t.clone();
                let n = br.node_mut(node).unwrap();
                if !n.ns.nft.is_empty() && !n.ns.nft.ends_with('\n') {
                    n.ns.nft.push('\n');
                }
                n.ns.nft.push_str(&format!(
                    "table inet labfilter {{\n  chain {hook} {{\n    type filter hook {hook} priority -10; policy accept;\n    {rule}\n  }}\n}}\n"
                ));
                out.push(Cand {
                    broken: br,
                    h2: format!("Titta på brandväggsreglerna (nft) i enheterna på vägen, särskilt {nm}."),
                    h3: format!("{nm} har en regel i kedjan {hook} som släpper (drop) trafiken: `{rule}`."),
                    solution: format!("Ta bort brandväggsregeln `{rule}` i {nm} (tabellen labfilter), eller lägg en accept-regel före den."),
                    pair: Some((a, b)),
                    target: None,
                });
            }
        }
    }
    out
}

/// Ett fel i routinginställningarna för `node`.
fn routing_cand(
    t: &Topology,
    node: NodeId,
    change: impl FnOnce(&mut Routing),
    h2: String,
    h3: String,
) -> Cand {
    let mut broken = t.clone();
    if let Some(n) = broken.node_mut(node) {
        change(&mut n.ns.routing);
    }
    Cand {
        broken,
        h2,
        solution: h3.clone(),
        h3,
        pair: None,
        target: None,
    }
}

/// De inte passiva gränssnitten: ett i taget, och alla på en gång. Med flera
/// vägar räcker ofta inte ett fel gränssnitt för att bryta nätet.
fn groups(active: Vec<usize>) -> Vec<Vec<usize>> {
    let mut out: Vec<Vec<usize>> = active.iter().map(|i| vec![*i]).collect();
    if active.len() > 1 {
        out.push(active);
    }
    out
}

fn names(list: Vec<&str>) -> String {
    list.join(" och ")
}

fn area_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let Some(o) = &n.ns.routing.ospf else { continue };
        let active: Vec<usize> = (0..o.ifaces.len()).filter(|i| !o.ifaces[*i].passive).collect();
        for group in groups(active) {
            let area = |i: usize| crate::frr::area_of(&o.ifaces[i].area);
            let right = area(group[0]);
            if group.iter().any(|i| area(*i) != right) {
                continue;
            }
            let Some(right) = right else { continue };
            let wrong = if right.is_unspecified() { "1" } else { "0" };
            let ifs = names(group.iter().map(|i| o.ifaces[*i].iface.as_str()).collect());
            let h3 = format!(
                "{}: {ifs} ligger i area {wrong} men ska ligga i area {}, som grannen.",
                n.name,
                u32::from(right)
            );
            out.push(routing_cand(
                t,
                n.id,
                |r| {
                    if let Some(o) = &mut r.ospf {
                        for i in &group {
                            o.ifaces[*i].area = wrong.into();
                        }
                    }
                },
                format!(
                    "Jämför areorna i OSPF-inställningarna för {} med grannarnas.",
                    n.name
                ),
                h3,
            ));
        }
    }
    out
}

fn as_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let Some(b) = &n.ns.routing.bgp else { continue };
        let hint = format!("Titta på BGP-inställningarna för {} och dess grannar.", n.name);
        // Ett nummer som ingen i ritningen har.
        let wrong = |asn: u32| asn.saturating_add(100);
        for (i, x) in b.neighbors.iter().enumerate() {
            let bad = wrong(x.remote_as);
            out.push(routing_cand(
                t,
                n.id,
                |r| {
                    if let Some(b) = &mut r.bgp {
                        b.neighbors[i].remote_as = bad;
                    }
                },
                hint.clone(),
                format!(
                    "{}: grannen {} har AS {}, inte {bad}.",
                    n.name, x.address, x.remote_as
                ),
            ));
        }
        let bad = wrong(b.asn);
        out.push(routing_cand(
            t,
            n.id,
            |r| {
                if let Some(b) = &mut r.bgp {
                    b.asn = bad;
                }
            },
            hint,
            format!("{}: det egna AS-numret ska vara {}, inte {bad}.", n.name, b.asn),
        ));
    }
    out
}

fn passive_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let hint = format!("Titta på vilka gränssnitt som är passiva i {}.", n.name);
        let fix = |ifs: String| {
            format!(
                "{}: {ifs} är passivt men ska inte vara det, eftersom en granne sitter där.",
                n.name
            )
        };
        if let Some(o) = &n.ns.routing.ospf {
            let active = (0..o.ifaces.len()).filter(|i| !o.ifaces[*i].passive).collect();
            for group in groups(active) {
                let ifs = names(group.iter().map(|i| o.ifaces[*i].iface.as_str()).collect());
                out.push(routing_cand(
                    t,
                    n.id,
                    |r| {
                        if let Some(o) = &mut r.ospf {
                            for i in &group {
                                o.ifaces[*i].passive = true;
                            }
                        }
                    },
                    hint.clone(),
                    fix(ifs),
                ));
            }
        }
        if let Some(rip) = &n.ns.routing.rip {
            let active = (0..rip.ifaces.len())
                .filter(|i| !rip.ifaces[*i].passive)
                .collect();
            for group in groups(active) {
                let ifs = names(group.iter().map(|i| rip.ifaces[*i].iface.as_str()).collect());
                out.push(routing_cand(
                    t,
                    n.id,
                    |r| {
                        if let Some(x) = &mut r.rip {
                            for i in &group {
                                x.ifaces[*i].passive = true;
                            }
                        }
                    },
                    hint.clone(),
                    fix(ifs),
                ));
            }
        }
    }
    out
}

pub(crate) fn candidates(
    t: &Topology,
    kind: FaultKind,
    pairs: &[(NodeId, NodeId)],
    rng: &mut Rng,
) -> Vec<Cand> {
    match kind {
        FaultKind::VlanWrong => vlan_cands(t),
        FaultKind::MaskWrong => mask_cands(t),
        FaultKind::MissingDefaultRoute => route_cands(t),
        FaultKind::WrongGateway => gateway_cands(t),
        FaultKind::NatWrong => nat_cands(t),
        FaultKind::VxlanWrong => vxlan_cands(t),
        FaultKind::FirewallBlock => firewall_cands(t, pairs, rng),
        FaultKind::IfaceDown => down_cands(t),
        FaultKind::ForwardingOff => forwarding_cands(t),
        FaultKind::DnsWrong => dns_cands(t),
        FaultKind::Loop => loop_cands(t),
        FaultKind::OspfArea => area_cands(t),
        FaultKind::BgpAs => as_cands(t),
        FaultKind::PassiveIface => passive_cands(t),
    }
}

fn first_hint(kind: FaultKind, from: &str, to: &str) -> String {
    match kind {
        FaultKind::VlanWrong => format!(
            "Kablarna och adresserna ser rätt ut, men {from} och {to} når ändå inte varandra. Tänk på lager 2: vad skiljer trafik åt i en switch?"
        ),
        FaultKind::MaskWrong => format!(
            "Använd Felsök och följ vägen från {from} till {to}. Stämmer adresserna med nätet de sitter i? Titta på nätmaskerna."
        ),
        FaultKind::MissingDefaultRoute => format!(
            "{from} når datorer i sitt eget nät men inte {to}. Hur vet en enhet vart den ska skicka trafik till andra nät?"
        ),
        FaultKind::WrongGateway => format!(
            "Paketet från {from} till {to} lämnar aldrig rätt nät. Kontrollera vart datorerna skickar trafik som ska ut ur nätet."
        ),
        FaultKind::NatWrong => format!(
            "{from} når sin egen router men svaret från {to} kommer aldrig tillbaka. Vad händer med avsändaradressen när trafiken lämnar det privata nätet?"
        ),
        FaultKind::VxlanWrong => format!(
            "{from} och {to} ligger i samma nät men på olika värdar. Hur kommer ramarna mellan värdarna?"
        ),
        FaultKind::FirewallBlock => format!(
            "Vägen mellan {from} och {to} finns och alla adresser stämmer, men trafiken kommer ändå inte fram. Vad kan släppa eller stoppa paket?"
        ),
        FaultKind::IfaceDown => format!(
            "Allt ser rätt ut i ritningen, men {from} och {to} når inte varandra. Är alla gränssnitt på vägen verkligen påslagna?"
        ),
        FaultKind::ForwardingOff => format!(
            "{from} når sin router men inte {to}. Vad krävs av en router för att skicka paket vidare mellan nät?"
        ),
        FaultKind::Loop => format!(
            "Allt mellan {from} och {to} ser rätt ut, men switcharnas lampor blinkar oavbrutet och ingenting kommer fram. Vad händer med en broadcast om kablarna går runt i en ring?"
        ),
        FaultKind::DnsWrong => format!(
            "Pinga {to} med dess adress: går det? Då är nätet helt, och felet sitter i hur {from} översätter namnet till en adress."
        ),
        FaultKind::OspfArea => format!(
            "{from} når inte {to}, fast kablar och adresser stämmer. Vilka rutter har routrarna lärt sig av OSPF, och har alla de grannar de borde?"
        ),
        FaultKind::BgpAs => format!(
            "{from} når inte {to}. Titta på BGP: är sessionerna uppe, och stämmer numren på båda sidor?"
        ),
        FaultKind::PassiveIface => format!(
            "{from} når inte {to}, fast kablar och adresser stämmer. Någon router pratar inte routing där den borde."
        ),
    }
}

struct Found {
    cand: Cand,
    pair: (NodeId, NodeId),
}

/// Letar ett giltigt fel av sorten `kind`. Uttömmande, så resultatet (finns/finns inte) beror inte på `rng`.
fn search(
    base: &Topology,
    kind: FaultKind,
    rng: &mut Rng,
    pairs: &[(NodeId, NodeId)],
    base_errs: &BTreeSet<String>,
) -> Option<Found> {
    let mut cands = candidates(base, kind, pairs, rng);
    rng.shuffle(&mut cands);
    let eps = endpoints(base);
    let ip_of = |id: NodeId| {
        eps.iter()
            .find(|e| e.0 == id)
            .map(|e| e.2.clone())
            .unwrap_or_default()
    };
    for cand in cands {
        if !new_errors(base_errs, &cand.broken).is_empty() {
            continue;
        }
        let mut ps: Vec<(NodeId, NodeId)> = match cand.pair {
            Some(p) => vec![p],
            None => pairs.to_vec(),
        };
        rng.shuffle(&mut ps);
        // Börja med de par som trasiga nätet bryter; ta det första. Ett namn som mål måste ge samma
        // adress som i det fungerande nätet.
        if let Some(p) = ps.into_iter().find(|(a, b)| match &cand.target {
            Some(name) => !reaches_expected(&cand.broken, *a, name, expected_ip(base, *a, name)),
            None => !reaches(&cand.broken, *a, &ip_of(*b)),
        }) {
            return Some(Found { cand, pair: p });
        }
    }
    None
}

/// Vilka fel går att stoppa in i `base` (med ett par datorer som felet bryter)?
pub fn applicable(base: &Topology) -> Vec<FaultKind> {
    let base_errs = error_messages(base);
    let pairs = reach_pairs(base);
    FaultKind::ALL
        .into_iter()
        .filter(|k| search(base, *k, &mut Rng(0), &pairs, &base_errs).is_some())
        .collect()
}

/// Gör ett felsökningsuppdrag av `base`. Samma `base`, sort och frö ger samma uppdrag.
/// `kind = None` väljer en sort bland dem som går att använda.
pub fn generate(base: &Topology, kind: Option<FaultKind>, seed: u64) -> Result<Scenario> {
    let base_errs = error_messages(base);
    if !base_errs.is_empty() {
        bail!(
            "Det fungerande nätet har fel och kan inte användas: {}",
            base_errs.into_iter().collect::<Vec<_>>().join("; ")
        );
    }
    let mut rng = Rng(seed);
    let pairs = reach_pairs(base);
    if pairs.is_empty() {
        bail!(
            "Ingen dator i nätet når någon annan, så det finns inget att förstöra. Ge datorerna adresser först."
        );
    }
    let kinds: Vec<FaultKind> = match kind {
        Some(k) => vec![k],
        None => {
            let mut v: Vec<FaultKind> = FaultKind::ALL.to_vec();
            rng.shuffle(&mut v);
            v
        }
    };
    let ip_of = |id: NodeId| {
        endpoints(base)
            .into_iter()
            .find(|e| e.0 == id)
            .map(|e| e.2)
            .unwrap_or_default()
    };
    for k in kinds {
        if let Some(f) = search(base, k, &mut rng, &pairs, &base_errs) {
            let (a, b) = f.pair;
            let (from, to) = (node_name(base, a), node_name(base, b));
            let dest = f.cand.target.clone().unwrap_or_else(|| ip_of(b));
            let hint_levels = vec![first_hint(k, &from, &to), f.cand.h2.clone(), f.cand.h3.clone()];
            return Ok(Scenario {
                base: base.clone(),
                broken: f.cand.broken,
                fault: k,
                target: (a, dest),
                hint_levels,
                solution: f.cand.solution,
                seed,
            });
        }
    }
    match kind {
        Some(k) => bail!("Felet \"{}\" går inte att stoppa in i det här nätet.", k.label()),
        None => bail!("Inget fel går att stoppa in i det här nätet."),
    }
}

/// (Målparet når fram, ritningen har inga nya fel).
pub fn criteria(s: &Scenario, current: &Topology) -> (bool, bool) {
    let (from, dest) = (&s.target.0, &s.target.1);
    if current.node(*from).is_none() {
        return (false, false);
    }
    (
        reaches_expected(current, *from, dest, expected_ip(&s.base, *from, dest)),
        new_errors(&error_messages(&s.base), current).is_empty(),
    )
}

/// Är uppdraget löst? Löst = målparet når fram i modellen (hur användaren än rättade) och
/// ritningen har inte fått några nya fel i `validate`.
pub fn check_solved(s: &Scenario, current: &Topology) -> Solved {
    let (from, dest) = (&s.target.0, &s.target.1);
    let from_name = s.from_name();
    let Some(n) = current.node(*from) else {
        return Solved {
            solved: false,
            message: format!("Datorn {from_name} finns inte längre i ritningen."),
        };
    };
    let new = new_errors(&error_messages(&s.base), current);
    if !new.is_empty() {
        return Solved {
            solved: false,
            message: format!("Ritningen har fått nya fel: {}", new.join("; ")),
        };
    }
    if reaches_expected(current, *from, dest, expected_ip(&s.base, *from, dest)) {
        Solved {
            solved: true,
            message: format!("Rätt! {} når nu {dest}. Felet var: {}", n.name, s.solution),
        }
    } else {
        Solved {
            solved: false,
            message: format!(
                "{} når fortfarande inte {dest}. Följ vägen med Felsök och leta vidare.",
                n.name
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates;

    fn nft_pkt<'a>(src: &str, dst: &str, iif: &'a str, oif: &'a str) -> Pkt<'a> {
        Pkt {
            port: None,
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            iif,
            oif,
        }
    }

    fn drops(nft: &str, hook: &str, pkt: &Pkt) -> bool {
        parse_chains(nft)
            .iter()
            .filter(|c| c.hook == hook)
            .any(|c| chain_verdict(c, pkt).0 == Verdict::Drop)
    }

    #[test]
    fn rng_is_deterministic() {
        let (mut a, mut b) = (Rng(7), Rng(7));
        assert_eq!(a.next_u64(), b.next_u64());
        assert_ne!(Rng(1).next_u64(), Rng(2).next_u64());
        let mut v = [1, 2, 3, 4, 5];
        Rng(3).shuffle(&mut v);
        let mut s = v;
        s.sort();
        assert_eq!(s, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn nft_parsing() {
        let nft = "table inet f {\n chain forward {\n type filter hook forward priority 0; policy drop;\n ct state established,related accept\n ip saddr 10.0.1.0/24 ip daddr 10.0.2.10 accept comment \"ok\"\n counter drop\n }\n}\n";
        assert!(!drops(
            nft,
            "forward",
            &nft_pkt("10.0.1.5", "10.0.2.10", "a", "b")
        ));
        assert!(drops(nft, "forward", &nft_pkt("10.0.3.5", "10.0.2.10", "a", "b")));
        assert!(!drops(nft, "input", &nft_pkt("10.0.3.5", "10.0.2.10", "a", "b")));
        let pol = "table inet f { }\ntable inet g {\n chain forward {\n type filter hook forward priority 0; policy drop;\n }\n}";
        assert!(drops(pol, "forward", &nft_pkt("1.1.1.1", "2.2.2.2", "a", "b")));
        let one = "table inet f {\n chain input { type filter hook input priority 0; policy accept; iifname \"eth0\" icmp type echo-request drop }\n}";
        assert!(drops(one, "input", &nft_pkt("1.1.1.1", "2.2.2.2", "eth0", "")));
        assert!(!drops(one, "input", &nft_pkt("1.1.1.1", "2.2.2.2", "eth1", "")));
        let set = "table ip f {\n chain forward {\n type filter hook forward priority 0; policy accept;\n ip saddr { 10.0.0.1, 10.0.1.0/24 } drop\n }\n}";
        assert!(drops(set, "forward", &nft_pkt("10.0.1.9", "2.2.2.2", "", "")));
        assert!(!drops(set, "forward", &nft_pkt("10.0.2.9", "2.2.2.2", "", "")));
        // NAT-tabeller har ingen filterhook.
        let nat = "table ip nat {\n chain postrouting {\n type nat hook postrouting priority 100;\n oifname \"eth1\" masquerade\n }\n}";
        assert!(parse_chains(nat).iter().all(|c| c.hook == "postrouting"));
    }

    fn foretagsnat() -> Topology {
        let tpl = templates::all()
            .into_iter()
            .find(|t| t.id == "foretagsnat")
            .unwrap();
        (tpl.build)()
    }

    /// Noden `name`s id.
    fn id_of(t: &Topology, name: &str) -> NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    /// Alla uppdrag av sorten `k` för mallen Företagsnät: felet bryter målet, rättningen återställer det.
    fn company_scenarios(k: FaultKind) -> Vec<Scenario> {
        let base = foretagsnat();
        assert!(applicable(&base).contains(&k), "{k:?} ska gå att stoppa in");
        (1..=6u64)
            .map(|seed| {
                let s = generate(&base, Some(k), seed).unwrap();
                assert_eq!(s.fault, k);
                assert_eq!(s.hint_levels.len(), 3);
                assert!(
                    reaches_expected(
                        &s.base,
                        s.target.0,
                        &s.target.1,
                        expected_ip(&s.base, s.target.0, &s.target.1)
                    ),
                    "{k:?} {seed}: base ska nå"
                );
                assert!(
                    !check_solved(&s, &s.broken).solved,
                    "{k:?} {seed}: broken ska inte nå"
                );
                assert!(check_solved(&s, &s.base).solved, "{k:?} {seed}");
                s
            })
            .collect()
    }

    #[test]
    fn nat_faults_break_and_fix() {
        let base = foretagsnat();
        // Ett pc1 -> inet1 fungerar tack vare NAT i rt1.
        let (pc1, inet1) = (id_of(&base, "pc1"), "192.0.2.100");
        assert!(reaches(&base, pc1, inet1));
        let ss = company_scenarios(FaultKind::NatWrong);
        for s in &ss {
            let rt1 = s.broken.node(id_of(&s.broken, "rt1")).unwrap();
            assert_ne!(rt1.ns.nat_iface, "eth1", "NAT-felet ska ligga i rt1");
            // Rättningen: NAT ut genom eth1 igen.
            let mut cur = s.broken.clone();
            cur.node_mut(rt1.id).unwrap().ns.nat_iface = "eth1".into();
            assert!(check_solved(s, &cur).solved, "{}", s.solution);
        }
        // Både fel gränssnitt och ingen NAT förekommer.
        let all = nat_cands(&base);
        assert!(all.iter().any(|c| {
            c.broken
                .node(id_of(&base, "rt1"))
                .unwrap()
                .ns
                .nat_iface
                .is_empty()
        }));
        assert!(
            all.iter()
                .any(|c| c.broken.node(id_of(&base, "rt1")).unwrap().ns.nat_iface == "eth0")
        );
        // En router utan NAT ger inga NAT-fel.
        let plain = (templates::all()[1].build)();
        assert!(!applicable(&plain).contains(&FaultKind::NatWrong));
    }

    #[test]
    fn firewall_zone_faults_break_and_fix() {
        let base = foretagsnat();
        let fw1 = id_of(&base, "fw1");
        let ss: Vec<Scenario> = (1..=40u64)
            .map(|seed| generate(&base, Some(FaultKind::FirewallBlock), seed).unwrap())
            .collect();
        let zone_faults: Vec<&Scenario> = ss
            .iter()
            .filter(|s| {
                s.broken.node(fw1).unwrap().ns.firewall_rules != base.node(fw1).unwrap().ns.firewall_rules
            })
            .collect();
        assert!(!zone_faults.is_empty(), "inget zonfel bland {} uppdrag", ss.len());
        for s in zone_faults {
            assert!(!check_solved(s, &s.broken).solved);
            assert!(check_solved(s, &s.base).solved);
            // Rättningen: brandväggens regler som de var.
            let mut cur = s.broken.clone();
            cur.node_mut(fw1).unwrap().ns.firewall_rules = base.node(fw1).unwrap().ns.firewall_rules.clone();
            assert!(check_solved(s, &cur).solved, "{}", s.solution);
        }
        // Båda sorterna kandidater finns: ta bort en tillåt-regel och en nekande regel först.
        let pairs = reach_pairs(&base);
        let cands = firewall_cands(&base, &pairs, &mut Rng(3));
        let base_rules = base.node(fw1).unwrap().ns.firewall_rules.len();
        let rules = |c: &Cand| c.broken.node(fw1).unwrap().ns.firewall_rules.len();
        assert!(cands.iter().any(|c| rules(c) + 1 == base_rules));
        assert!(cands.iter().any(|c| rules(c) == base_rules + 1));
    }

    #[test]
    fn dns_faults_break_and_fix() {
        let base = foretagsnat();
        // Namnet slås upp i dns1 och går fram.
        let pc1 = id_of(&base, "pc1");
        assert_eq!(
            resolve_name(&base, pc1, "www.foretag.se"),
            Some("10.80.2.10".parse().unwrap())
        );
        assert_eq!(
            resolve_name(&base, pc1, "WWW.foretag.se."),
            resolve_name(&base, pc1, "www.foretag.se")
        );
        assert_eq!(resolve_name(&base, pc1, "finns-inte.foretag.se"), None);
        assert_eq!(resolve_name(&base, pc1, "www.annat.se"), None);
        let ss = company_scenarios(FaultKind::DnsWrong);
        let mut shapes = BTreeSet::new();
        for s in &ss {
            assert!(s.target.1.ends_with(".foretag.se"), "{}", s.target.1);
            assert!(s.mission().contains(&s.target.1));
            // Adressen i sig fungerar: felet sitter i namnuppslagningen.
            let ip = expected_ip(&s.base, s.target.0, &s.target.1).unwrap().to_string();
            assert!(reaches(&s.broken, s.target.0, &ip), "{}", s.solution);
            shapes.insert(s.solution.split(' ').next().unwrap().to_string());
        }
        assert!(shapes.len() >= 2, "{shapes:?}");
        // Alla tre felen går att rätta: pekar fel, saknas och fel namnserver.
        let base_dns = base.node(id_of(&base, "dns1")).unwrap().ns.services[0]
            .zones
            .clone();
        let cands = dns_cands(&base);
        let by = |f: &dyn Fn(&Topology) -> bool| cands.iter().filter(|c| f(&c.broken)).count();
        let dns1 = id_of(&base, "dns1");
        let recs = |t: &Topology| t.node(dns1).unwrap().ns.services[0].zones[0].records.clone();
        assert!(
            by(&|t| recs(t).len() + 1 == base_dns[0].records.len()) > 0,
            "post saknas"
        );
        assert!(
            by(&|t| recs(t).len() == base_dns[0].records.len() && recs(t) != base_dns[0].records) > 0,
            "post pekar fel"
        );
        assert!(
            by(&|t| t.node(pc1).unwrap().ns.nameservers != base.node(pc1).unwrap().ns.nameservers) > 0,
            "fel namnserver"
        );
        // En post som pekar på en annan dator räknas inte som rättad.
        let s = &ss[0];
        let mut other = s.base.clone();
        let (a, b) = (id_of(&other, "dns1"), id_of(&other, "db1"));
        assert_ne!(a, b);
        let www = other.node_mut(a).unwrap().ns.services[0].zones[0]
            .records
            .iter_mut()
            .find(|r| record_fqdn("foretag.se", &r.name) == s.target.1);
        if let Some(r) = www {
            r.value = "10.80.1.60".into();
            assert!(!check_solved(s, &other).solved);
        }
        // Mallar utan DNS har inga DNS-fel.
        assert!(!applicable(&(templates::all()[1].build)()).contains(&FaultKind::DnsWrong));
    }

    #[test]
    fn routing_faults_only_where_routing_is_used() {
        let template = |id: &str| (templates::all().into_iter().find(|t| t.id == id).unwrap().build)();
        let routing = [FaultKind::OspfArea, FaultKind::BgpAs, FaultKind::PassiveIface];
        let of = |t: &Topology| -> Vec<FaultKind> {
            applicable(t)
                .into_iter()
                .filter(|k| routing.contains(k))
                .collect()
        };
        assert_eq!(
            of(&template("ospf")),
            [FaultKind::OspfArea, FaultKind::PassiveIface]
        );
        assert_eq!(of(&template("bgp")), [FaultKind::BgpAs]);
        assert!(of(&template("nordvik")).is_empty());
        // RIP i stället för OSPF ger passiva fel.
        let mut rip = template("ospf");
        for n in &mut rip.nodes {
            if let Some(o) = n.ns.routing.ospf.take() {
                n.ns.routing.rip = Some(crate::frr::Rip {
                    ifaces: o
                        .ifaces
                        .into_iter()
                        .map(|i| crate::frr::RipIface {
                            iface: i.iface,
                            passive: i.passive,
                        })
                        .collect(),
                    update: 0,
                });
            }
        }
        assert_eq!(of(&rip), [FaultKind::PassiveIface]);
        // Varje sådant uppdrag går att lösa, och felsökningen pekar på orsaken.
        for base in [template("ospf"), template("bgp"), rip] {
            for k in of(&base) {
                for seed in 1..=8 {
                    let s = generate(&base, Some(k), seed).unwrap();
                    assert!(!check_solved(&s, &s.broken).solved, "{}", s.solution);
                    assert!(check_solved(&s, &s.base).solved, "{}", s.solution);
                    assert!(!s.hint_levels[1].is_empty() && s.hint_levels[2] == s.solution);
                    if k != FaultKind::PassiveIface || base.nodes.iter().all(|n| n.ns.routing.rip.is_none()) {
                        let found = pathtrace::troubleshoot(&s.broken, None);
                        assert!(
                            found.iter().any(|f| f.message.contains("area")
                                || f.message.contains("AS")
                                || f.message.contains("passivt")),
                            "{}: {found:?}",
                            s.solution
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_template_every_kind() {
        let mut total = 0;
        for tpl in templates::all() {
            let base = (tpl.build)();
            let kinds = applicable(&base);
            for k in kinds {
                for seed in [1u64, 2, 3] {
                    let s = generate(&base, Some(k), seed)
                        .unwrap_or_else(|e| panic!("{} {k:?} {seed}: {e}", tpl.id));
                    total += 1;
                    assert_eq!(s.fault, k);
                    assert_eq!(s.hint_levels.len(), 3, "{}", tpl.id);
                    assert!(!s.solution.is_empty());
                    assert!(
                        reaches(&s.base, s.target.0, &s.target.1),
                        "{} {k:?}: base ska nå",
                        tpl.id
                    );
                    assert!(
                        !reaches(&s.broken, s.target.0, &s.target.1),
                        "{} {k:?}: broken ska inte nå",
                        tpl.id
                    );
                    assert!(
                        !validate::has_errors(&validate::validate(&s.broken)),
                        "{} {k:?}",
                        tpl.id
                    );
                    let ok = check_solved(&s, &s.base);
                    assert!(ok.solved, "{} {k:?}: {}", tpl.id, ok.message);
                    let no = check_solved(&s, &s.broken);
                    assert!(!no.solved, "{} {k:?}", tpl.id);
                    // Deterministiskt.
                    assert_eq!(generate(&base, Some(k), seed).unwrap(), s);
                }
            }
        }
        assert!(total > 20, "bara {total} scenarier");
    }

    #[test]
    fn generate_without_kind_works_and_varies() {
        let base = (templates::all()[1].build)();
        let mut kinds = BTreeSet::new();
        for seed in 0..12 {
            let s = generate(&base, None, seed).unwrap();
            assert!(!check_solved(&s, &s.broken).solved);
            kinds.insert(s.fault);
        }
        assert!(kinds.len() >= 3, "{kinds:?}");
    }

    #[test]
    fn firewall_fix_by_removing_table_solves() {
        let base = (templates::all()[1].build)();
        let s = generate(&base, Some(FaultKind::FirewallBlock), 5).unwrap();
        let mut cur = s.broken.clone();
        for n in &mut cur.nodes {
            if let Some(p) = n.ns.nft.find("table inet labfilter") {
                n.ns.nft.truncate(p);
            }
        }
        assert!(check_solved(&s, &cur).solved);
    }

    #[test]
    fn new_validate_errors_block_solved() {
        let base = (templates::all()[1].build)();
        let s = generate(&base, Some(FaultKind::IfaceDown), 1).unwrap();
        let mut cur = s.base.clone();
        let nm = cur
            .nodes
            .iter()
            .find(|n| n.kind == NodeKind::Pc)
            .unwrap()
            .name
            .clone();
        cur.node_mut(
            cur.nodes
                .iter()
                .find(|n| n.kind == NodeKind::Pc && n.name == nm)
                .unwrap()
                .id,
        )
        .unwrap()
        .name = "r".into(); // dubblett: validate klagar
        let r = check_solved(&s, &cur);
        assert!(!r.solved, "{}", r.message);
    }

    #[test]
    fn loop_faults_break_and_fix() {
        let base = (templates::all()
            .into_iter()
            .find(|t| t.id == "stp")
            .unwrap()
            .build)();
        let mut kinds = BTreeSet::new();
        for seed in 0..12 {
            let s = generate(&base, Some(FaultKind::Loop), seed).unwrap();
            assert!(!check_solved(&s, &s.broken).solved);
            // Rätta: slå på STP ...
            let mut stp = s.broken.clone();
            for n in stp.nodes.iter_mut().filter(|n| n.kind.is_switch()) {
                n.switch.stp = true;
            }
            assert!(
                check_solved(&s, &stp).solved,
                "{}",
                check_solved(&s, &stp).message
            );
            // ... eller ta bort en kabel i ringen.
            let loops = crate::stp::unprotected_loops(&s.broken);
            let extra = s
                .broken
                .links
                .iter()
                .filter(|l| base.link(l.id).is_none())
                .map(|l| l.id)
                .next();
            kinds.insert(extra.is_some());
            let mut cut = s.broken.clone();
            cut.remove_link(extra.unwrap_or_else(|| *loops.last().unwrap()));
            if extra.is_some() {
                assert!(
                    check_solved(&s, &cut).solved,
                    "{}",
                    check_solved(&s, &cut).message
                );
            }
        }
        assert_eq!(kinds.len(), 2, "båda sorternas loop ska förekomma");
    }

    #[test]
    fn mission_text() {
        let base = (templates::all()[0].build)();
        let s = generate(&base, Some(FaultKind::IfaceDown), 1).unwrap();
        assert!(s.mission().starts_with("Felsökningsuppdrag: "));
        assert!(s.mission().contains(&s.target.1));
    }
}
