//! L3-switchen i Nätlabb: en switch och bredvid den routern `<namn>-l3`,
//! kopplad med en trunk. Routerns `eth0` bär VLAN 1 och `eth0.N` är
//! SVI:n för VLAN N. Cisco-importen (`crate::import`) och
//! kommandoraden (`interface vlan N`) bygger den på samma sätt.

use crate::model::{LinkId, MAX_IFNAME, NodeId, NodeKind, SubIface, Topology, VlanMode};

/// `text` avkortad så att `text` + `tail` ryms i ett gränssnittsnamn.
pub fn fit(text: &str, tail: &str) -> String {
    let keep = MAX_IFNAME.saturating_sub(tail.len());
    let mut s: String = text.chars().take(keep).collect();
    s.push_str(tail);
    s.chars().take(MAX_IFNAME).collect()
}

/// Routern som hör till switchen, om den finns och är kopplad till den.
pub fn router_of(t: &Topology, switch: NodeId) -> Option<NodeId> {
    let name = fit(&t.node(switch)?.name, "-l3");
    t.links_of(switch).map(|l| l.other(switch)).find(|&r| {
        t.node(r)
            .is_some_and(|n| n.kind == NodeKind::Router && n.name == name)
    })
}

/// Kabeln mellan switchen och dess router.
pub fn trunk(t: &Topology, switch: NodeId) -> Option<LinkId> {
    let r = router_of(t, switch)?;
    t.links_of(switch).find(|l| l.other(switch) == r).map(|l| l.id)
}

/// Gör switchens ände av `link` till en trunk för `vids`.
pub fn set_trunk(t: &mut Topology, link: LinkId, switch: NodeId, mut vids: Vec<u16>) {
    vids.sort_unstable();
    vids.dedup();
    if let Some(l) = t.link_mut(link) {
        let end = if l.a.node == switch { &mut l.a } else { &mut l.b };
        end.iface.native_vlan = vids.contains(&1).then_some(1);
        end.iface.vlan = VlanMode::Trunk(vids);
    }
}

/// VLAN:en som trunken bär.
fn trunk_vids(t: &Topology, link: LinkId, switch: NodeId) -> Vec<u16> {
    match t
        .link(link)
        .and_then(|l| l.ends_for(switch))
        .map(|(me, _)| &me.iface.vlan)
    {
        Some(VlanMode::Trunk(v)) => v.clone(),
        _ => Vec::new(),
    }
}

/// Ett portnamn som ingen annan använder.
fn free_port(t: &Topology, base: &str) -> String {
    let used = |name: &str| {
        t.links
            .iter()
            .flat_map(|l| [&l.a.iface.name, &l.b.iface.name])
            .any(|n| n == name)
    };
    let mut name = base.to_string();
    let mut i = 2;
    while used(&name) && i < 100 {
        name = fit(base, &i.to_string());
        i += 1;
    }
    name
}

/// Ett SVI:s inställningar (på routern).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Svi {
    pub vid: u16,
    pub addrs: Vec<String>,
    pub down: bool,
}

/// Switchens SVI:er, i VLAN-ordning.
pub fn svis(t: &Topology, switch: NodeId) -> Vec<Svi> {
    let (Some(r), Some(link)) = (router_of(t, switch), trunk(t, switch)) else {
        return Vec::new();
    };
    let Some((me, _)) = t.link(link).and_then(|l| l.ends_for(r)) else {
        return Vec::new();
    };
    let mut out: Vec<Svi> = me
        .iface
        .vlans
        .iter()
        .map(|v| Svi {
            vid: v.vid,
            addrs: v.addrs.clone(),
            down: v.down,
        })
        .collect();
    if trunk_vids(t, link, switch).contains(&1) {
        out.push(Svi {
            vid: 1,
            addrs: me.iface.addrs.clone(),
            down: false,
        });
    }
    out.sort_by_key(|s| s.vid);
    out
}

/// Gränssnittet i routern för VLAN `vid`.
pub fn iface_name(vid: u16) -> String {
    if vid == 1 {
        "eth0".into()
    } else {
        format!("eth0.{vid}")
    }
}

/// Skapar routern och trunken när de saknas, och ser till att VLAN `vid`
/// finns i trunken och har ett SVI. Ger routern.
pub fn ensure(t: &mut Topology, switch: NodeId, vid: u16) -> Result<NodeId, String> {
    let sw = t.node(switch).ok_or("Switchen finns inte.")?;
    if !sw.kind.is_switch() {
        return Err(format!("{} är inte en switch.", sw.name));
    }
    let (sw_name, pos) = (sw.name.clone(), sw.pos);
    let base = fit(&sw_name, "-l3");
    let router = match router_of(t, switch) {
        Some(r) => r,
        None => {
            if t.nodes.iter().any(|n| n.name == base) {
                return Err(format!(
                    "Det finns redan en enhet som heter {base} men den är inte kopplad till {sw_name}."
                ));
            }
            let id = t.add_node(NodeKind::Router, [pos[0], (pos[1] - 90.0).max(0.0)]);
            if let Some(n) = t.node_mut(id) {
                n.name = base.clone();
                n.ns.forwarding = true;
            }
            id
        }
    };
    let link = match trunk(t, switch) {
        Some(l) => l,
        None => {
            let port = free_port(t, &base);
            let id = t.add_link(switch, router);
            if let Some(l) = t.link_mut(id) {
                l.a.iface.name = port;
                l.b.iface.name = "eth0".into();
            }
            set_trunk(t, id, switch, Vec::new());
            id
        }
    };
    let mut vids = trunk_vids(t, link, switch);
    vids.push(vid);
    set_trunk(t, link, switch, vids);
    if vid != 1
        && let Some(l) = t.link_mut(link)
    {
        let end = if l.a.node == router { &mut l.a } else { &mut l.b };
        if !end.iface.vlans.iter().any(|v| v.vid == vid) {
            end.iface.vlans.push(SubIface {
                vid,
                ..SubIface::default()
            });
        }
    }
    Ok(router)
}

/// `no interface vlan N`: tar bort SVI:n och dess DHCP-relä. Utan SVI:er och
/// annat inställt försvinner routern också.
pub fn remove(t: &mut Topology, switch: NodeId, vid: u16) -> Result<(), String> {
    let (Some(router), Some(link)) = (router_of(t, switch), trunk(t, switch)) else {
        return Err(format!("Det finns inget interface vlan {vid}."));
    };
    if !svis(t, switch).iter().any(|s| s.vid == vid) {
        return Err(format!("Det finns inget interface vlan {vid}."));
    }
    let mut vids = trunk_vids(t, link, switch);
    vids.retain(|v| *v != vid);
    set_trunk(t, link, switch, vids.clone());
    let name = iface_name(vid);
    if let Some(l) = t.link_mut(link) {
        let end = if l.a.node == router { &mut l.a } else { &mut l.b };
        if vid == 1 {
            end.iface.addrs.clear();
        } else {
            end.iface.vlans.retain(|v| v.vid != vid);
        }
    }
    if let Some(n) = t.node_mut(router) {
        n.ns.vrrp.retain(|v| v.iface != name);
        n.ns.hsrp.retain(|g| g.iface != name);
        if let Some(e) = &mut n.ns.eigrp {
            e.passive.retain(|p| p != &name);
            e.ifaces.retain(|i| i.iface != name);
        }
        n.ns.ip_policy.retain(|p| p.iface != name);
        if let Some(r) = &mut n.ns.dhcp_relay {
            r.ifaces.retain(|i| *i != name);
            if r.ifaces.is_empty() {
                n.ns.dhcp_relay = None;
            }
        }
    }
    // Som en router ser ut när den just ritats.
    let mut fresh = Topology::default();
    let id = fresh.add_node(NodeKind::Router, [0.0, 0.0]);
    let mut plain = fresh.node(id).map(|n| n.ns.clone()).unwrap_or_default();
    plain.forwarding = t.node(router).is_some_and(|n| n.ns.forwarding);
    if vids.is_empty() && t.links_of(router).count() == 1 && t.node(router).is_some_and(|n| n.ns == plain) {
        t.remove_node(router);
    }
    Ok(())
}
