//! Länkaggregering: flera kablar mellan två enheter slås ihop till ett
//! bond-gränssnitt (LACP, 802.3ad, eller aktiv/reserv).
//!
//! En grupp är alla kablar med `Link::bond` mellan samma två enheter (minst
//! två). Den första kabeln (lägst id) bär bondets inställningar: adresser, VLAN
//! och resten på dess `Iface`. De andra kablarna bidrar bara med sina
//! gränssnitt. [`logical`] ger ritningen så som nätet ser den: en kabel per
//! grupp, med bondets namn, så att spårning, validering och adressering inte
//! tror att parallella kablar är en loop eller två nät.
//!
//! En grupp kan också gå från en enhet till **två** switchar (MLAG). Kablarna
//! har då dessutom samma nummer i `Link::mlag`. Den gemensamma änden får ett
//! bond av alla kablarna, och i LACP får varje switch ett eget bond med sina
//! (se [`crate::mlag`]). I aktiv/reserv har switcharna vanliga portar.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::model::{Iface, Link, LinkId, NodeId, NodeKind, Topology};

/// Hur trafiken delas mellan kablarna.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BondMode {
    /// LACP (802.3ad): alla kablar används, och båda ändarna förhandlar.
    #[default]
    #[serde(rename = "lacp")]
    Lacp,
    /// Aktiv/reserv: en kabel i taget, nästa tar över om den går ner.
    #[serde(rename = "active-backup")]
    ActiveBackup,
}

impl BondMode {
    pub const ALL: [BondMode; 2] = [BondMode::Lacp, BondMode::ActiveBackup];

    pub fn label(self) -> &'static str {
        match self {
            BondMode::Lacp => "LACP (802.3ad)",
            BondMode::ActiveBackup => "aktiv/reserv",
        }
    }

    /// Namnet i kommandona och i MCP (`lacp`, `active-backup`).
    pub fn name(self) -> &'static str {
        match self {
            BondMode::Lacp => "lacp",
            BondMode::ActiveBackup => "active-backup",
        }
    }
}

/// En grupp kablar som utgör ett bond.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Den ena änden. Med två switchar: enheten med alla kablarna.
    pub a: NodeId,
    /// Den andra änden. Med två switchar: switchen på den första kabeln.
    pub b: NodeId,
    /// Den andra switchen, i en grupp mot två switchar.
    pub second: Option<NodeId>,
    /// Kablarna, lägst id först (den bär inställningarna).
    pub links: Vec<LinkId>,
    pub mode: BondMode,
}

impl Group {
    pub fn primary(&self) -> LinkId {
        self.links[0]
    }

    /// Alla enheter i gruppen.
    pub fn nodes(&self) -> Vec<NodeId> {
        [Some(self.a), Some(self.b), self.second]
            .into_iter()
            .flatten()
            .collect()
    }
}

/// Ett bond på en enhet: kablarna det är byggt av, den första bär dess
/// inställningar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub node: NodeId,
    pub links: Vec<LinkId>,
}

impl Part {
    pub fn primary(&self) -> LinkId {
        self.links[0]
    }
}

/// Gruppens kablar till `node`, lägst id först.
pub fn links_to(t: &Topology, g: &Group, node: NodeId) -> Vec<LinkId> {
    g.links
        .iter()
        .copied()
        .filter(|id| t.link(*id).is_some_and(|l| l.ends_for(node).is_some()))
        .collect()
}

/// Bonden som gruppen ger. Ett vanligt bond har ett i var ände. Mot två
/// switchar har enheten ett, och i LACP har varje switch ett med sina kablar;
/// i aktiv/reserv har switcharna vanliga portar.
pub fn parts(t: &Topology, g: &Group) -> Vec<Part> {
    let part = |node: NodeId| Part {
        node,
        links: links_to(t, g, node),
    };
    match (g.second, g.mode) {
        (Some(_), BondMode::ActiveBackup) => vec![part(g.a)],
        _ => g.nodes().into_iter().map(part).collect(),
    }
}

/// Alla bond i alla grupper.
pub fn all_parts(t: &Topology) -> Vec<(Group, Part)> {
    groups(t)
        .into_iter()
        .flat_map(|g| {
            parts(t, &g)
                .into_iter()
                .map(|p| (g.clone(), p))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Bondet på `node` som kabeln ingår i. `None` för en kabel utanför bond, och
/// för switchens port i aktiv/reserv mot två switchar.
pub fn part_of(t: &Topology, link: LinkId, node: NodeId) -> Option<Part> {
    let g = group_of(t, link)?;
    parts(t, &g)
        .into_iter()
        .find(|p| p.node == node && p.links.contains(&link))
}

fn pair(a: NodeId, b: NodeId) -> (NodeId, NodeId) {
    (a.min(b), a.max(b))
}

/// Kan en kabel mellan de här enheterna ingå i ett bond? Båda behöver ett eget
/// gränssnitt.
pub fn can_bond(t: &Topology, a: NodeId, b: NodeId) -> bool {
    a != b
        && [a, b]
            .iter()
            .all(|n| t.node(*n).is_some_and(|n| !n.kind.is_single_iface()))
}

/// Alla bond i ritningen, i ordning efter den första kabeln.
pub fn groups(t: &Topology) -> Vec<Group> {
    let mut by_pair: BTreeMap<(NodeId, NodeId), Vec<(LinkId, BondMode)>> = BTreeMap::new();
    let mut marked: BTreeMap<u32, Vec<&Link>> = BTreeMap::new();
    for l in &t.links {
        if let Some(mode) = l.bond
            && can_bond(t, l.a.node, l.b.node)
        {
            match l.mlag {
                Some(n) => marked.entry(n).or_default().push(l),
                None => by_pair
                    .entry(pair(l.a.node, l.b.node))
                    .or_default()
                    .push((l.id, mode)),
            }
        }
    }
    let mut out = Vec::new();
    for mut links in marked.into_values() {
        links.sort_by_key(|l| l.id);
        match dual(t, &links) {
            Some(g) => out.push(g),
            // Bara en switch kvar: ett vanligt bond mellan de två.
            None => {
                for l in links {
                    if let Some(mode) = l.bond {
                        by_pair
                            .entry(pair(l.a.node, l.b.node))
                            .or_default()
                            .push((l.id, mode));
                    }
                }
            }
        }
    }
    out.extend(
        by_pair
            .into_iter()
            .filter(|(_, v)| v.len() >= 2)
            .map(|((a, b), mut v)| {
                v.sort_by_key(|x| x.0);
                Group {
                    a,
                    b,
                    second: None,
                    mode: v[0].1,
                    links: v.into_iter().map(|x| x.0).collect(),
                }
            }),
    );
    out.sort_by_key(Group::primary);
    out
}

/// Gruppen mot två switchar som de märkta kablarna (lägst id först) bildar:
/// alla har en enhet gemensam och går från den till exakt två switchar.
fn dual(t: &Topology, links: &[&Link]) -> Option<Group> {
    let first = links.first()?;
    [first.a.node, first.b.node].into_iter().find_map(|h| {
        let others: Vec<NodeId> = links
            .iter()
            .map(|l| l.ends_for(h).map(|_| l.other(h)))
            .collect::<Option<_>>()?;
        let set: BTreeSet<NodeId> = others.iter().copied().collect();
        let switches = set.iter().all(|n| t.node(*n).is_some_and(|n| n.kind.is_switch()));
        if set.len() != 2 || !switches {
            return None;
        }
        Some(Group {
            a: h,
            b: others[0],
            second: set.into_iter().find(|n| *n != others[0]),
            mode: first.bond?,
            links: links.iter().map(|l| l.id).collect(),
        })
    })
}

/// Gruppen som kabeln ingår i.
pub fn group_of(t: &Topology, link: LinkId) -> Option<Group> {
    t.link(link)?.bond?;
    groups(t).into_iter().find(|g| g.links.contains(&link))
}

/// Bondets gränssnittsnamn på `node`: `bond<n>` i en namnrymd, och
/// `nlbond<n>a` eller `nlbond<n>b` (efter kabelns ände) i datorns egen, där
/// två switchars bond måste ha olika namn.
pub fn iface_name(t: &Topology, node: NodeId, primary: LinkId) -> String {
    if t.node(node).is_some_and(|n| n.netns().is_some()) {
        format!("bond{primary}")
    } else {
        let a = t.link(primary).is_some_and(|l| l.a.node == node);
        format!("nlbond{primary}{}", if a { 'a' } else { 'b' })
    }
}

fn cable_up(t: &Topology, id: LinkId) -> bool {
    t.link(id).is_some_and(|l| l.a.iface.up && l.b.iface.up)
}

/// Ritningen så som nätet ser den: varje bond är en enda kabel med bondets
/// gränssnittsnamn. Mot två switchar blir det en kabel till en av dem (den
/// första med en kabel som är uppe); kabeln mellan switcharna leder till den
/// andra. Utan bond lånas ritningen som den är.
pub fn logical(t: &Topology) -> Cow<'_, Topology> {
    let groups = groups(t);
    if groups.is_empty() {
        return Cow::Borrowed(t);
    }
    let mut out = t.clone();
    for g in &groups {
        if g.second.is_some() {
            logical_dual(t, &mut out, g);
            continue;
        }
        // Bondet är uppe så länge någon kabel är uppe i båda ändar.
        let up = g.links.iter().any(|id| cable_up(t, *id));
        let names = [g.a, g.b].map(|n| (n, iface_name(t, n, g.primary())));
        if let Some(l) = out.link_mut(g.primary()) {
            for (n, name) in names {
                let ep = if l.a.node == n { &mut l.a } else { &mut l.b };
                ep.iface.name = name;
                ep.iface.up = up;
            }
        }
        out.links.retain(|l| !g.links[1..].contains(&l.id));
    }
    Cow::Owned(out)
}

fn logical_dual(t: &Topology, out: &mut Topology, g: &Group) {
    let Some(second) = g.second else { return };
    let sides = [g.b, second].map(|s| (s, links_to(t, g, s)));
    let (switch, side) = sides
        .iter()
        .find(|(_, l)| l.iter().any(|id| cable_up(t, *id)))
        .unwrap_or(&sides[0]);
    let rep = side
        .iter()
        .copied()
        .find(|id| cable_up(t, *id))
        .unwrap_or(side[0]);
    let up = g.links.iter().any(|id| cable_up(t, *id));
    let end = |id: LinkId, n: NodeId| t.link(id).and_then(|l| l.ends_for(n)).map(|e| e.0.iface.clone());
    let Some(mut host) = end(g.primary(), g.a) else {
        return;
    };
    host.name = iface_name(t, g.a, g.primary());
    host.up = up;
    // I LACP har switchen ett bond, i aktiv/reserv en vanlig port.
    let port = (g.mode == BondMode::Lacp)
        .then(|| end(side[0], *switch))
        .flatten()
        .map(|mut i| {
            i.name = iface_name(t, *switch, side[0]);
            i.up = up;
            i
        });
    if let Some(l) = out.link_mut(rep) {
        let (h, s) = if l.a.node == g.a {
            (&mut l.a, &mut l.b)
        } else {
            (&mut l.b, &mut l.a)
        };
        h.iface = host;
        if let Some(p) = port {
            s.iface = p;
        }
    }
    out.links.retain(|l| l.id == rep || !g.links.contains(&l.id));
}

/// Har gränssnittet några egna inställningar?
fn configured(i: &Iface) -> bool {
    !i.addrs.is_empty()
        || i.vlan != Default::default()
        || i.native_vlan.is_some()
        || !i.vlans.is_empty()
        || i.dhcp
        || !i.auto6.is_off()
        || i.dot1x
        || i.eap.is_some()
        || i.stp_cost.is_some()
        || i.stp_priority.is_some()
        || i.mtu.is_some()
}

/// Flyttar inställningarna (allt utom namn och av/på) från `from` till `to`.
fn move_settings(from: &mut Iface, to: &mut Iface) {
    let name = to.name.clone();
    let up = to.up;
    *to = from.clone();
    to.name = name;
    to.up = up;
    *from = Iface {
        name: std::mem::take(&mut from.name),
        up: from.up,
        bridged: from.bridged,
        ..Iface::default()
    };
}

/// Slår ihop alla kablar mellan `a` och `b` till ett bond, eller löser upp det
/// (`mode` = `None`). Inställningarna samlas på den första kabeln. Ger antalet
/// kablar.
pub fn set(t: &mut Topology, a: NodeId, b: NodeId, mode: Option<BondMode>) -> Result<usize> {
    let ids = cables(t, a, b);
    // En grupp mot två switchar löses upp i sin helhet.
    let marks: BTreeSet<u32> = ids.iter().filter_map(|id| t.link(*id)?.mlag).collect();
    if mode.is_some() {
        if !can_bond(t, a, b) {
            bail!("En virtuell maskin, en Azure-VM och ett befintligt gränssnitt kan inte ha bond.");
        }
        if ids.len() < 2 {
            bail!("Länkaggregering behöver minst två kablar mellan enheterna.");
        }
        for node in [a, b] {
            gather(t, node, &ids);
        }
    }
    clear_marks(t, &marks);
    for id in &ids {
        if let Some(l) = t.link_mut(*id) {
            l.bond = mode;
        }
    }
    Ok(ids.len())
}

/// Kablarna mellan `a` och `b`, lägst id först.
fn cables(t: &Topology, a: NodeId, b: NodeId) -> Vec<LinkId> {
    let mut ids: Vec<LinkId> = t
        .links
        .iter()
        .filter(|l| pair(l.a.node, l.b.node) == pair(a, b))
        .map(|l| l.id)
        .collect();
    ids.sort_unstable();
    ids
}

/// Samlar `node`s inställningar på den första av kablarna `ids`.
fn gather(t: &mut Topology, node: NodeId, ids: &[LinkId]) {
    let primary = ids[0];
    let has = |t: &Topology, id: LinkId| {
        t.link(id)
            .and_then(|l| l.ends_for(node))
            .is_some_and(|(e, _)| configured(&e.iface))
    };
    if !has(t, primary)
        && let Some(from) = ids[1..].iter().copied().find(|id| has(t, *id))
    {
        transfer(t, node, from, primary);
    }
    for id in &ids[1..] {
        if let Some(l) = t.link_mut(*id) {
            let ep = if l.a.node == node { &mut l.a } else { &mut l.b };
            let mut drop = Iface::default();
            move_settings(&mut ep.iface, &mut drop);
        }
    }
}

/// Löser upp grupperna mot två switchar med numren `marks`.
fn clear_marks(t: &mut Topology, marks: &BTreeSet<u32>) {
    for l in &mut t.links {
        if l.mlag.is_some_and(|m| marks.contains(&m)) {
            l.bond = None;
            l.mlag = None;
        }
    }
}

/// Slår ihop alla kablar från `h` till switcharna `s1` och `s2` till en grupp
/// (`mode` = `None` löser upp den). Den lägsta kabeln till `s1` eller `s2`
/// bär enhetens inställningar. Ger antalet kablar.
pub fn set_dual(
    t: &mut Topology,
    h: NodeId,
    s1: NodeId,
    s2: NodeId,
    mode: Option<BondMode>,
) -> Result<usize> {
    let (one, two) = (cables(t, h, s1), cables(t, h, s2));
    let mut ids: Vec<LinkId> = one.iter().chain(&two).copied().collect();
    ids.sort_unstable();
    let marks: BTreeSet<u32> = ids.iter().filter_map(|id| t.link(*id)?.mlag).collect();
    let Some(mode) = mode else {
        clear_marks(t, &marks);
        return Ok(ids.len());
    };
    if s1 == s2 || h == s1 || h == s2 {
        bail!("Välj en enhet och två olika switchar.");
    }
    if ![s1, s2]
        .iter()
        .all(|s| t.node(*s).is_some_and(|n| n.kind.is_switch()))
    {
        bail!("De två i andra änden måste vara switchar.");
    }
    if !can_bond(t, h, s1) {
        bail!("En virtuell maskin, en Azure-VM och ett befintligt gränssnitt kan inte ha bond.");
    }
    if one.is_empty() || two.is_empty() {
        bail!("Enheten behöver minst en kabel till var och en av de två switcharna.");
    }
    clear_marks(t, &marks);
    gather(t, h, &ids);
    // I LACP har varje switch ett bond; i aktiv/reserv vanliga portar.
    if mode == BondMode::Lacp {
        gather(t, s1, &one);
        gather(t, s2, &two);
    }
    // Lika inställningar på båda switcharnas portar, om bara den ena har några.
    let port = |t: &Topology, s: NodeId, id: LinkId| {
        t.link(id).and_then(|l| l.ends_for(s)).map(|e| e.0.iface.clone())
    };
    for (from, to) in [((s1, one[0]), (s2, two[0])), ((s2, two[0]), (s1, one[0]))] {
        if let (Some(f), Some(d)) = (port(t, from.0, from.1), port(t, to.0, to.1))
            && configured(&f)
            && !configured(&d)
            && let Some(l) = t.link_mut(to.1)
        {
            let ep = if l.a.node == to.0 { &mut l.a } else { &mut l.b };
            ep.iface.vlan = f.vlan.clone();
            ep.iface.native_vlan = f.native_vlan;
            ep.iface.mtu = f.mtu;
        }
    }
    for id in &ids {
        if let Some(l) = t.link_mut(*id) {
            l.bond = Some(mode);
            l.mlag = Some(ids[0]);
        }
    }
    Ok(ids.len())
}

/// Flyttar inställningarna på `node`s ände från en kabel till en annan.
fn transfer(t: &mut Topology, node: NodeId, from: LinkId, to: LinkId) {
    let end = |t: &Topology, id: LinkId| {
        t.link(id)
            .and_then(|l| l.ends_for(node))
            .map(|e| e.0.iface.clone())
    };
    let (Some(mut f), Some(mut d)) = (end(t, from), end(t, to)) else {
        return;
    };
    move_settings(&mut f, &mut d);
    for (id, new) in [(from, f), (to, d)] {
        if let Some(l) = t.link_mut(id) {
            let ep = if l.a.node == node { &mut l.a } else { &mut l.b };
            ep.iface = new;
        }
    }
}

/// Anropas innan kabeln `id` tas bort: bär den ett bonds inställningar flyttas
/// de till nästa kabel.
pub fn before_remove(t: &mut Topology, id: LinkId) {
    let Some(g) = group_of(t, id) else { return };
    for p in parts(t, &g) {
        if p.primary() == id && p.links.len() > 1 {
            transfer(t, p.node, id, p.links[1]);
        }
    }
}

/// De grupper mot två switchar som kabeln går att ingå i: (enheten, switchen
/// på kabeln, den andra switchen). En switch som enhet kräver en kabel mellan
/// de två andra, så att en kabel mellan två switchar inte ger konstiga förslag.
pub fn dual_choices(t: &Topology, link: LinkId) -> Vec<(NodeId, NodeId, NodeId)> {
    let Some(l) = t.link(link) else {
        return Vec::new();
    };
    let is_switch = |n: NodeId| t.node(n).is_some_and(|n| n.kind.is_switch());
    let joined = |a: NodeId, b: NodeId| t.links.iter().any(|l| pair(l.a.node, l.b.node) == pair(a, b));
    let mut out = Vec::new();
    for (h, s1) in [(l.a.node, l.b.node), (l.b.node, l.a.node)] {
        if !is_switch(s1) || !can_bond(t, h, s1) {
            continue;
        }
        let others: BTreeSet<NodeId> = t.links_of(h).map(|l| l.other(h)).collect();
        for s2 in others {
            if s2 != s1 && is_switch(s2) && (!is_switch(h) || joined(s1, s2)) {
                out.push((h, s1, s2));
            }
        }
    }
    out
}

/// Switchens portar i gruppen (aktiv/reserv mot två switchar) och om de har
/// länk, ur `ip -d -j link show` i datorns namnrymd.
pub fn parse_ports(json: &str, ports: &[String]) -> Vec<(String, bool)> {
    let all: Vec<serde_json::Value> = serde_json::from_str(json).unwrap_or_default();
    all.iter()
        .filter_map(|l| {
            let name = l["ifname"].as_str()?;
            ports
                .iter()
                .any(|p| p == name)
                .then(|| (name.to_string(), l["operstate"] == "UP"))
        })
        .collect()
}

/// Bondläget (och gruppen mot två switchar) som en ny kabel mellan `a` och `b`
/// ska ärva (annars blir den en loop bredvid bondet).
pub fn inherited(t: &Topology, a: NodeId, b: NodeId) -> (Option<BondMode>, Option<u32>) {
    t.links
        .iter()
        .find(|l| pair(l.a.node, l.b.node) == pair(a, b) && l.bond.is_some())
        .map_or((None, None), |l| (l.bond, l.mlag))
}

/// Gränssnitten (kärnans namn) som ingår i bondet på `node`.
pub fn members(t: &Topology, g: &Group, node: NodeId) -> Vec<(String, bool)> {
    g.links
        .iter()
        .filter_map(|id| {
            let l = t.link(*id)?;
            let (me, peer) = l.ends_for(node)?;
            Some((t.placement(me, peer)?.ifname, me.iface.up))
        })
        .collect()
}

/// Är `node` en Open vSwitch, som har egna bond-portar?
pub fn is_ovs(t: &Topology, node: NodeId) -> bool {
    t.node(node).is_some_and(|n| n.kind == NodeKind::OvsSwitch)
}

/// Har kärnan modulen `bonding` (inbyggd, laddad eller som går att ladda)?
pub fn kernel_has_bonding() -> bool {
    std::path::Path::new("/sys/module/bonding").exists()
        || ["modprobe", "/usr/sbin/modprobe", "/sbin/modprobe"]
            .iter()
            .any(|m| {
                std::process::Command::new(m)
                    .args(["-n", "bonding"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            })
}

// ------------------------------------------------------------------ liveinfo

/// `ip [-n NS] -d -j link show`.
pub fn links_argv(ns: Option<&str>) -> Vec<String> {
    let mut v = vec!["ip".to_string()];
    if let Some(ns) = ns {
        v.extend(["-n".to_string(), ns.to_string()]);
    }
    v.extend(["-d", "-j", "link", "show"].map(String::from));
    v
}

/// `ovs-appctl bond/show NAMN`.
pub fn ovs_show_argv(bond: &str) -> Vec<String> {
    ["ovs-appctl", "bond/show", bond].map(String::from).to_vec()
}

/// En kabels läge i ett bond.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    /// Bär kabeln trafik just nu?
    pub active: bool,
}

/// Medlemmarna i `bond` ur `ip -d -j link show`. I LACP är en kabel aktiv när
/// den har länk och hör till samma aggregator som bondet använder; i
/// aktiv/reserv när den är den aktiva.
pub fn parse_links(json: &str, bond: &str) -> Vec<Member> {
    let all: Vec<serde_json::Value> = serde_json::from_str(json).unwrap_or_default();
    let used = all
        .iter()
        .find(|l| l["ifname"] == bond)
        .and_then(|l| l["linkinfo"]["info_data"]["ad_info"]["aggregator"].as_u64());
    all.iter()
        .filter(|l| l["master"] == bond)
        .filter_map(|l| {
            let d = &l["linkinfo"]["info_slave_data"];
            let up = d["mii_status"] == "UP";
            let agg = d["ad_aggregator_id"].as_u64();
            let active = up
                && match used {
                    Some(_) => agg == used,
                    None => d["state"] == "ACTIVE",
                };
            Some(Member {
                name: l["ifname"].as_str()?.to_string(),
                active,
            })
        })
        .collect()
}

/// Medlemmarna ur `ovs-appctl bond/show`: `member v1: enabled` (äldre
/// versioner skriver `slave`). I aktiv/reserv bär bara den aktiva trafik.
pub fn parse_ovs(out: &str) -> Vec<Member> {
    let backup = out.lines().any(|l| l.trim() == "bond_mode: active-backup");
    let mut v: Vec<Member> = Vec::new();
    let mut active_one = None;
    for l in out.lines() {
        let t = l.trim();
        if let Some(rest) = t.strip_prefix("member ").or_else(|| t.strip_prefix("slave "))
            && !l.starts_with(char::is_whitespace)
            && let Some((name, state)) = rest.split_once(": ")
        {
            v.push(Member {
                name: name.to_string(),
                active: state.trim() == "enabled",
            });
        } else if t == "active member" || t == "active slave" {
            active_one = v.len().checked_sub(1);
        }
    }
    if backup {
        for (i, m) in v.iter_mut().enumerate() {
            m.active &= Some(i) == active_one;
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Två switchar med två kablar och en dator på vardera.
    fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.add_link(a, b);
        t.add_link(a, b);
        (t, a, b)
    }

    #[test]
    fn ipv6_installningen_foljer_med_till_forsta_kabeln() {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Pc, [100.0, 0.0]);
        let first = t.add_link(a, b);
        let second = t.add_link(a, b);
        t.link_mut(second).unwrap().b.iface.auto6 = crate::model::Auto6::Slaac;
        set(&mut t, a, b, Some(BondMode::Lacp)).unwrap();
        assert_eq!(t.link(first).unwrap().b.iface.auto6, crate::model::Auto6::Slaac);
        assert!(t.link(second).unwrap().b.iface.auto6.is_off());
    }

    #[test]
    fn grupp_och_logisk_vy() {
        let (mut t, a, b) = lab();
        assert!(matches!(logical(&t), Cow::Borrowed(_)));
        assert_eq!(set(&mut t, b, a, Some(BondMode::Lacp)).unwrap(), 2);
        let g = groups(&t);
        assert_eq!(g.len(), 1);
        let p = g[0].primary();
        let l = logical(&t);
        assert_eq!(l.links.len(), 1);
        assert_eq!(l.links[0].a.iface.name, format!("nlbond{p}a"));
        // En ny kabel mellan samma switchar går med i bondet.
        t.add_link(a, b);
        assert_eq!(groups(&t)[0].links.len(), 3);
        // En avstängd kabel släcker inte bondet.
        t.link_mut(p).unwrap().a.iface.up = false;
        assert!(logical(&t).links[0].a.iface.up);
        set(&mut t, a, b, None).unwrap();
        assert!(groups(&t).is_empty());
    }

    #[test]
    fn installningarna_foljer_med() {
        let mut t = Topology::default();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let first = t.add_link(pc, sw);
        let second = t.add_link(pc, sw);
        t.link_mut(second).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        set(&mut t, pc, sw, Some(BondMode::ActiveBackup)).unwrap();
        assert_eq!(t.link(first).unwrap().a.iface.addrs, ["10.0.0.1/24"]);
        assert!(t.link(second).unwrap().a.iface.addrs.is_empty());
        assert_eq!(logical(&t).links[0].a.iface.name, format!("bond{first}"));
        // Tas den första kabeln bort flyttas adressen till den andra.
        t.remove_link(first);
        assert_eq!(t.link(second).unwrap().a.iface.addrs, ["10.0.0.1/24"]);
        assert_eq!(t.link(second).unwrap().a.iface.name, "eth1");
    }

    #[test]
    fn kraven() {
        let mut t = Topology::default();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let vm = t.add_node(NodeKind::Vm, [0.0, 0.0]);
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.add_link(pc, sw);
        t.add_link(sw, vm);
        assert!(set(&mut t, pc, sw, Some(BondMode::Lacp)).is_err());
        assert!(set(&mut t, sw, vm, Some(BondMode::Lacp)).is_err());
        let s = serde_json::to_string(&BondMode::ActiveBackup).unwrap();
        assert_eq!(s, "\"active-backup\"");
    }

    #[test]
    fn laser_karnans_bond() {
        let j = r#"[{"ifname":"bond3","linkinfo":{"info_data":{"ad_info":{"aggregator":1}}}},
          {"ifname":"eth0","master":"bond3","linkinfo":{"info_slave_data":{"state":"ACTIVE","mii_status":"UP","ad_aggregator_id":1}}},
          {"ifname":"eth1","master":"bond3","linkinfo":{"info_slave_data":{"state":"BACKUP","mii_status":"DOWN","ad_aggregator_id":2}}}]"#;
        let m = parse_links(j, "bond3");
        assert_eq!(m.len(), 2);
        assert!(m[0].active && !m[1].active);
    }

    /// Server med en kabel till var och en av två switchar.
    fn mlag_lab() -> (Topology, NodeId, NodeId, NodeId) {
        let mut t = Topology::default();
        let h = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let s1 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let s2 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.add_link(h, s1);
        t.add_link(h, s2);
        t.add_link(s1, s2);
        (t, h, s1, s2)
    }

    #[test]
    fn tva_switchar() {
        let (mut t, h, s1, s2) = mlag_lab();
        let first = t.links[0].id;
        let second = t.links[1].id;
        t.link_mut(second).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        assert_eq!(set_dual(&mut t, h, s1, s2, Some(BondMode::Lacp)).unwrap(), 2);
        let g = groups(&t);
        assert_eq!(g.len(), 1);
        assert_eq!((g[0].a, g[0].b, g[0].second), (h, s1, Some(s2)));
        assert_eq!(t.link(first).unwrap().a.iface.addrs, ["10.0.0.1/24"]);
        let p = parts(&t, &g[0]);
        assert_eq!(p.len(), 3);
        assert_eq!(p[2].links, [second]);
        // Nätet ser en kabel till s1 och kabeln mellan switcharna.
        let l = logical(&t);
        assert_eq!(l.links.len(), 2);
        assert_eq!(l.link(first).unwrap().a.iface.name, format!("bond{first}"));
        assert_eq!(l.link(first).unwrap().b.iface.name, format!("nlbond{first}b"));
        // Är kabeln till s1 nere går vägen via s2, med enhetens adress.
        t.link_mut(first).unwrap().a.iface.up = false;
        let l = logical(&t);
        let rep = l.link(second).unwrap();
        assert!(l.link(first).is_none() && rep.a.iface.up);
        assert_eq!(rep.a.iface.name, format!("bond{first}"));
        assert_eq!(rep.a.iface.addrs, ["10.0.0.1/24"]);
        assert_eq!(rep.b.iface.name, format!("nlbond{second}b"));
        // En ny kabel till en av switcharna går med i gruppen.
        let third = t.add_link(h, s1);
        assert_eq!(groups(&t)[0].links.len(), 3);
        t.remove_link(third);
        // Tas den enda kabeln till s1 bort blir resten en vanlig kabel med adressen.
        t.remove_link(first);
        assert!(groups(&t).is_empty());
        assert_eq!(t.link(second).unwrap().a.iface.addrs, ["10.0.0.1/24"]);
    }

    #[test]
    fn tva_switchar_aktiv_reserv_och_av() {
        let (mut t, h, s1, s2) = mlag_lab();
        set_dual(&mut t, h, s1, s2, Some(BondMode::ActiveBackup)).unwrap();
        let g = &groups(&t)[0];
        assert_eq!(parts(&t, g).len(), 1);
        assert_eq!(logical(&t).links[0].b.iface.name, t.links[0].b.iface.name);
        set(&mut t, h, s2, None).unwrap();
        assert!(t.links.iter().all(|l| l.bond.is_none() && l.mlag.is_none()));
        assert!(set_dual(&mut t, h, s1, s1, Some(BondMode::Lacp)).is_err());
        assert!(set_dual(&mut t, s1, h, s2, Some(BondMode::Lacp)).is_err());
        // Vanliga bond sparas utan det nya fältet.
        set(&mut t, s1, s2, None).unwrap();
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("mlag"), "{json}");
    }

    #[test]
    fn mallen_har_ingen_loop_och_sparningen_tar_en_hel_kabel() {
        let mut t = crate::templates::all()
            .into_iter()
            .find(|x| x.id == "mlag")
            .map(|x| (x.build)())
            .unwrap();
        assert!(crate::stp::unprotected_loops(&t).is_empty());
        let pc2 = t.nodes.iter().find(|n| n.name == "pc2").unwrap().id;
        let reached = |t: &Topology| {
            let tr = crate::pathtrace::trace(t, pc2, "10.0.0.10", None).unwrap();
            matches!(tr.outcome, crate::pathtrace::Outcome::Reached)
        };
        assert!(reached(&t));
        // Vilken av serverns kablar som än är nere går vägen via den andra.
        for i in 0..2 {
            t.links[i].a.iface.up = false;
            assert!(reached(&t), "kabel {i}");
            t.links[i].a.iface.up = true;
        }
        assert_eq!(dual_choices(&t, t.links[0].id).len(), 1);
    }

    #[test]
    fn laser_ovs_bond() {
        let out = "---- nlbond3 ----\nbond_mode: active-backup\n\nmember v-a: enabled\n  may-enable: true\n\nmember v-b: enabled\n  active member\n  may-enable: true\n";
        let m = parse_ovs(out);
        assert_eq!(m.iter().map(|m| m.active).collect::<Vec<_>>(), [false, true]);
    }
}
