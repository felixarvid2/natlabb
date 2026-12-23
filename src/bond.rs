//! Länkaggregering: flera kablar mellan två enheter slås ihop till ett
//! bond-gränssnitt (LACP, 802.3ad, eller aktiv/reserv).
//!
//! En grupp är alla kablar med `Link::bond` mellan samma två enheter (minst
//! två). Den första kabeln (lägst id) bär bondets inställningar: adresser, VLAN
//! och resten på dess `Iface`. De andra kablarna bidrar bara med sina
//! gränssnitt. [`logical`] ger ritningen så som nätet ser den: en kabel per
//! grupp, med bondets namn, så att spårning, validering och adressering inte
//! tror att parallella kablar är en loop eller två nät.

use std::borrow::Cow;
use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::model::{Iface, LinkId, NodeId, NodeKind, Topology};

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
    pub a: NodeId,
    pub b: NodeId,
    /// Kablarna, lägst id först (den bär inställningarna).
    pub links: Vec<LinkId>,
    pub mode: BondMode,
}

impl Group {
    pub fn primary(&self) -> LinkId {
        self.links[0]
    }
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
    for l in &t.links {
        if let Some(mode) = l.bond
            && can_bond(t, l.a.node, l.b.node)
        {
            by_pair
                .entry(pair(l.a.node, l.b.node))
                .or_default()
                .push((l.id, mode));
        }
    }
    let mut out: Vec<Group> = by_pair
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|((a, b), mut v)| {
            v.sort_by_key(|x| x.0);
            Group {
                a,
                b,
                mode: v[0].1,
                links: v.into_iter().map(|x| x.0).collect(),
            }
        })
        .collect();
    out.sort_by_key(Group::primary);
    out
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

/// Ritningen så som nätet ser den: varje bond är en enda kabel med bondets
/// gränssnittsnamn. Utan bond lånas ritningen som den är.
pub fn logical(t: &Topology) -> Cow<'_, Topology> {
    let groups = groups(t);
    if groups.is_empty() {
        return Cow::Borrowed(t);
    }
    let mut out = t.clone();
    for g in &groups {
        // Bondet är uppe så länge någon kabel är uppe i båda ändar.
        let up = g
            .links
            .iter()
            .any(|id| t.link(*id).is_some_and(|l| l.a.iface.up && l.b.iface.up));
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
    let mut ids: Vec<LinkId> = t
        .links
        .iter()
        .filter(|l| pair(l.a.node, l.b.node) == pair(a, b))
        .map(|l| l.id)
        .collect();
    ids.sort_unstable();
    if mode.is_some() {
        if !can_bond(t, a, b) {
            bail!("En virtuell maskin, en Azure-VM och ett befintligt gränssnitt kan inte ha bond.");
        }
        if ids.len() < 2 {
            bail!("Länkaggregering behöver minst två kablar mellan enheterna.");
        }
        let primary = ids[0];
        for node in [a, b] {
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
    }
    for id in &ids {
        if let Some(l) = t.link_mut(*id) {
            l.bond = mode;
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
    if let Some(g) = group_of(t, id)
        && g.primary() == id
    {
        for node in [g.a, g.b] {
            transfer(t, node, id, g.links[1]);
        }
    }
}

/// Bondläget som en ny kabel mellan `a` och `b` ska ärva (annars blir den en
/// loop bredvid bondet).
pub fn inherited(t: &Topology, a: NodeId, b: NodeId) -> Option<BondMode> {
    t.links
        .iter()
        .find(|l| pair(l.a.node, l.b.node) == pair(a, b) && l.bond.is_some())
        .and_then(|l| l.bond)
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

    #[test]
    fn laser_ovs_bond() {
        let out = "---- nlbond3 ----\nbond_mode: active-backup\n\nmember v-a: enabled\n  may-enable: true\n\nmember v-b: enabled\n  active member\n  may-enable: true\n";
        let m = parse_ovs(out);
        assert_eq!(m.iter().map(|m| m.active).collect::<Vec<_>>(), [false, true]);
    }
}
