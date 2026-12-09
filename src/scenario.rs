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
//! att regeln inte matchar. NAT (masquerade) modelleras inte i `pathtrace`, så `NatWrong`
//! genereras inte (se `applicable`).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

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
    /// Fel NAT-konfiguration. Modelleras inte i `pathtrace`: genereras aldrig.
    NatWrong,
    VxlanWrong,
    FirewallBlock,
    IfaceDown,
    ForwardingOff,
}

impl FaultKind {
    pub const ALL: [FaultKind; 9] = [
        FaultKind::VlanWrong,
        FaultKind::MaskWrong,
        FaultKind::MissingDefaultRoute,
        FaultKind::WrongGateway,
        FaultKind::NatWrong,
        FaultKind::VxlanWrong,
        FaultKind::FirewallBlock,
        FaultKind::IfaceDown,
        FaultKind::ForwardingOff,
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
        }
    }

    /// 1 = lätt, 2 = medel, 3 = svår.
    pub fn difficulty(self) -> u8 {
        match self {
            FaultKind::IfaceDown | FaultKind::ForwardingOff | FaultKind::MissingDefaultRoute => 1,
            FaultKind::MaskWrong | FaultKind::WrongGateway | FaultKind::VlanWrong => 2,
            FaultKind::FirewallBlock | FaultKind::VxlanWrong | FaultKind::NatWrong => 3,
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
                matches &= matches!(toks[i + 2], "icmp" | "1");
                i += 3;
            }
            "meta" if i + 2 < toks.len() && toks[i + 1] == "l4proto" => {
                matches &= matches!(toks[i + 2], "icmp" | "1");
                i += 3;
            }
            "icmp" => {
                // `icmp type echo-request ...`: ping är ICMP.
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
fn firewall_on_path(t: &Topology, hops: &[Hop], to_node: Option<NodeId>, dst: Ipv4Addr) -> Option<FwBlock> {
    let first = hops.first()?;
    let src = iface_addr(t, first.node, &first.out_iface)
        .map(|a| a.0)
        .or_else(|| all_addrs(t).into_iter().find(|a| a.0 == first.node).map(|a| a.2))?;
    for (i, h) in hops.iter().enumerate().skip(1) {
        let last = i + 1 == hops.len();
        let to_here = last && to_node == Some(h.node);
        let pkt = Pkt {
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
    firewall_on_path(t, &tr.hops, tr.to_node, dst)
}

/// Når `from` fram till `to` (modellen, inklusive brandvägg)?
pub fn reaches(t: &Topology, from: NodeId, to: &str) -> bool {
    let Ok(tr) = pathtrace::trace(t, from, to, None) else {
        return false;
    };
    if tr.outcome != Outcome::Reached {
        return false;
    }
    let Ok(dst) = tr.to_ip.parse::<Ipv4Addr>() else {
        return false;
    };
    firewall_on_path(t, &tr.hops, tr.to_node, dst).is_none()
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

fn reach_pairs(base: &Topology) -> Vec<(NodeId, NodeId)> {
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

fn error_messages(t: &Topology) -> BTreeSet<String> {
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
struct Cand {
    broken: Topology,
    /// Ledtråd 2 (vilken typ av inställning), och 3 (nästan svaret).
    h2: String,
    h3: String,
    solution: String,
    /// Fel som bara fungerar för ett visst par (brandvägg).
    pair: Option<(NodeId, NodeId)>,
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
                vid: wrong,
                addrs: s.addrs.clone(),
                mtu: s.mtu,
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
            }
        })
        .collect()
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
        for (node, hook) in spots {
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
                });
            }
        }
    }
    out
}

fn candidates(t: &Topology, kind: FaultKind, pairs: &[(NodeId, NodeId)], rng: &mut Rng) -> Vec<Cand> {
    match kind {
        FaultKind::VlanWrong => vlan_cands(t),
        FaultKind::MaskWrong => mask_cands(t),
        FaultKind::MissingDefaultRoute => route_cands(t),
        FaultKind::WrongGateway => gateway_cands(t),
        FaultKind::NatWrong => Vec::new(),
        FaultKind::VxlanWrong => vxlan_cands(t),
        FaultKind::FirewallBlock => firewall_cands(t, pairs, rng),
        FaultKind::IfaceDown => down_cands(t),
        FaultKind::ForwardingOff => forwarding_cands(t),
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
        FaultKind::NatWrong => {
            format!("Följ trafiken från {from} till {to} och titta på vad som händer med adresserna.")
        }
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
        // Börja med de par som trasiga nätet bryter; ta det första.
        if let Some(p) = ps
            .into_iter()
            .find(|(a, b)| !reaches(&cand.broken, *a, &ip_of(*b)))
        {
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
        Some(FaultKind::NatWrong) => bail!(
            "Fel NAT kan inte genereras: pathtrace modellerar inte NAT, så det går inte att kontrollera att felet bryter något."
        ),
        Some(k) => vec![k],
        None => {
            let mut v: Vec<FaultKind> = FaultKind::ALL
                .into_iter()
                .filter(|k| *k != FaultKind::NatWrong)
                .collect();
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
            let dest = ip_of(b);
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
    if reaches(current, *from, dest) {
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

    #[test]
    fn nat_is_not_generated() {
        let t = (templates::all()[1].build)();
        assert!(generate(&t, Some(FaultKind::NatWrong), 1).is_err());
        for tpl in templates::all() {
            assert!(!applicable(&(tpl.build)()).contains(&FaultKind::NatWrong));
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
    fn mission_text() {
        let base = (templates::all()[0].build)();
        let s = generate(&base, Some(FaultKind::IfaceDown), 1).unwrap();
        assert!(s.mission().starts_with("Felsökningsuppdrag: "));
        assert!(s.mission().contains(&s.target.1));
    }
}
