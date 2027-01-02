//! Vilken del av ritningen når värdens riktiga nät? Lager 2-segmentet räknas ut från varje enhet som
//! når utanför labbet. Det som är tveksamt räknas som sammankopplat (VLAN skiljer inte något åt).
//! Allt i segmentet är låst för gäster, se [`check`].

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::model::{Link, LinkId, Node, NodeId, NodeKind, Topology};

const DENIED: &str =
    "Den delen av nätet når värdens riktiga nät. Gäster får inte ändra den. Be värden göra det.";

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    /// En enhet vars alla portar hänger ihop: switch, värden själv, VM, Azure, befintligt kort.
    Node(NodeId),
    Port(NodeId, String),
    /// Bryggan i en enhet: bryggade gränssnitt, VXLAN och accesspunkten.
    Bridge(NodeId),
    Vni(u32),
    /// Allt trådlöst räknas som ett nät.
    Radio,
}

#[derive(Default)]
struct Sets {
    ids: HashMap<Key, usize>,
    up: Vec<usize>,
    exits: Vec<usize>,
}

impl Sets {
    fn id(&mut self, k: Key) -> usize {
        let next = self.up.len();
        let id = *self.ids.entry(k).or_insert(next);
        if id == next {
            self.up.push(id);
        }
        id
    }

    fn root(&mut self, mut i: usize) -> usize {
        while self.up[i] != i {
            self.up[i] = self.up[self.up[i]];
            i = self.up[i];
        }
        i
    }

    fn join(&mut self, a: Key, b: Key) {
        let (a, b) = (self.id(a), self.id(b));
        let (a, b) = (self.root(a), self.root(b));
        self.up[a] = b;
    }

    fn exit(&mut self, k: Key) {
        let i = self.id(k);
        self.exits.push(i);
    }
}

/// Enheterna och kablarna i de segment som når utanför labbet.
#[derive(Default)]
pub struct Reach {
    pub nodes: HashSet<NodeId>,
    pub links: HashSet<LinkId>,
    /// Enheterna på en switch: bryggan ligger på datorn själv, som tar emot router advertisements.
    pub on_computer: HashSet<NodeId>,
}

/// Datorn själv: allt som ligger i dess egen namnrymd.
fn is_root(n: &Node) -> bool {
    n.ns.in_root
}

/// Når enheten utanför labbet av sig själv?
fn leaves_lab(n: &Node) -> bool {
    match n.kind {
        NodeKind::External | NodeKind::Azure | NodeKind::Aws => true,
        // En befintlig container har kvar sina egna nät. En ny startas utan nät.
        NodeKind::Container => n.container.existing,
        // Egna QEMU-argument kan ge maskinen fler nätverkskort.
        NodeKind::Vm => !n.vm.extra_args.trim().is_empty(),
        _ => is_root(n),
    }
}

/// Punkten i `n` där kabeländen sitter. `station`: andra änden är en trådlös dator.
fn end(n: &Node, iface: &str, bridged: bool, station: bool) -> Key {
    if n.kind.is_switch() || n.kind.is_single_iface() || is_root(n) {
        Key::Node(n.id)
    } else if bridged || station {
        Key::Bridge(n.id)
    } else {
        Key::Port(n.id, iface.to_string())
    }
}

/// Alla adresser som står på något i ritningen.
fn lab_addresses(t: &Topology) -> HashSet<IpAddr> {
    let parse = |s: &str| s.split('/').next().and_then(|a| a.trim().parse::<IpAddr>().ok());
    let ends = t.links.iter().flat_map(|l| [&l.a.iface, &l.b.iface]);
    let mut out: HashSet<IpAddr> = ends
        .flat_map(|i| i.addrs.iter().chain(i.vlans.iter().flat_map(|v| &v.addrs)))
        .filter_map(|a| parse(a))
        .collect();
    let loopbacks = t.nodes.iter().filter_map(|n| n.ns.routing.evpn.as_ref());
    out.extend(loopbacks.filter_map(|e| parse(&e.loopback)));
    out
}

pub fn reach(t: &Topology) -> Reach {
    let nodes: HashMap<NodeId, &Node> = t.nodes.iter().map(|n| (n.id, n)).collect();
    let mut s = Sets::default();
    // Var varje gränssnitt hamnade, för det som pekas ut med namn.
    let mut ports: HashMap<(NodeId, &str), Key> = HashMap::new();
    let mut ends: Vec<(&Link, [(NodeId, Key); 2])> = Vec::with_capacity(t.links.len());
    for l in &t.links {
        let (Some(&a), Some(&b)) = (nodes.get(&l.a.node), nodes.get(&l.b.node)) else {
            continue;
        };
        let at = |n: &Node, me: &crate::model::Iface, other: &crate::model::Iface| {
            end(n, &me.name, me.bridged, other.wifi.is_some() && me.wifi.is_none())
        };
        let ka = at(a, &l.a.iface, &l.b.iface);
        let kb = at(b, &l.b.iface, &l.a.iface);
        for (e, k) in [(&l.a, &ka), (&l.b, &kb)] {
            ports.insert((e.node, e.iface.name.as_str()), k.clone());
            if e.iface.wifi.is_some() {
                s.join(k.clone(), Key::Radio);
            }
        }
        s.join(ka.clone(), kb.clone());
        ends.push((l, [(a.id, ka), (b.id, kb)]));
    }
    // En befintlig container har sina gränssnitt på egna punkter.
    for ((id, _), k) in &ports {
        if nodes[id].kind == NodeKind::Container && leaves_lab(nodes[id]) {
            s.exit(k.clone());
        }
    }
    let lab = lab_addresses(t);
    for &n in nodes.values() {
        if leaves_lab(n) {
            s.exit(Key::Node(n.id));
        }
        if n.ns.ap.is_some() {
            s.join(Key::Bridge(n.id), Key::Radio);
        }
        // En switchs tunnlar går från datorns eget nät.
        for v in &n.switch.vxlans {
            s.join(Key::Node(n.id), Key::Vni(v.vni));
            s.exit(Key::Vni(v.vni));
        }
        for v in &n.ns.vxlans {
            let here = end(n, &v.name, v.bridged, false);
            s.join(here, Key::Vni(v.vni));
            // Motparten finns inte i ritningen: tunneln kan gå ut ur labbet.
            let remote = v.remote.trim();
            if !remote.is_empty() && !remote.parse::<IpAddr>().is_ok_and(|a| lab.contains(&a)) {
                s.exit(Key::Vni(v.vni));
            }
        }
        if let Some(e) = &n.ns.routing.evpn {
            for v in &e.vnis {
                for port in &v.ifaces {
                    let port = port.trim();
                    let base = port.split('.').next().unwrap_or(port);
                    let k = ports
                        .get(&(n.id, port))
                        .or_else(|| ports.get(&(n.id, base)))
                        .cloned()
                        .unwrap_or_else(|| end(n, port, false, false));
                    s.join(k, Key::Vni(v.vni));
                }
            }
        }
    }
    let exits: HashSet<usize> = std::mem::take(&mut s.exits)
        .into_iter()
        .map(|i| s.root(i))
        .collect();
    let switched: Vec<usize> = nodes
        .values()
        .filter(|n| n.kind.is_switch())
        .map(|n| s.id(Key::Node(n.id)))
        .collect();
    let switched: HashSet<usize> = switched.into_iter().map(|i| s.root(i)).collect();
    let mut out = Reach::default();
    let keys: Vec<(Key, usize)> = s.ids.iter().map(|(k, i)| (k.clone(), *i)).collect();
    for (k, i) in keys {
        if let Key::Node(n) | Key::Bridge(n) | Key::Port(n, _) = k {
            let root = s.root(i);
            if exits.contains(&root) {
                out.nodes.insert(n);
            }
            if switched.contains(&root) {
                out.on_computer.insert(n);
            }
        }
    }
    for (l, [(_, a), _]) in ends {
        let i = s.id(a);
        if exits.contains(&s.root(i)) {
            out.links.insert(l.id);
        }
    }
    out
}

/// Servrarna som ett DHCP-relä i segmentet skickar vidare till: deras svar hamnar där.
fn relay_targets(t: &Topology, r: &Reach) -> HashSet<NodeId> {
    let wanted: HashSet<&str> = t
        .nodes
        .iter()
        .filter(|n| r.nodes.contains(&n.id))
        .filter_map(|n| n.ns.dhcp_relay.as_ref())
        .map(|d| d.server.trim())
        .collect();
    if wanted.is_empty() {
        return HashSet::new();
    }
    let has = |i: &crate::model::Iface| {
        i.addrs
            .iter()
            .chain(i.vlans.iter().flat_map(|v| &v.addrs))
            .any(|a| wanted.contains(a.split('/').next().unwrap_or_default()))
    };
    t.links
        .iter()
        .flat_map(|l| [&l.a, &l.b])
        .filter(|e| has(&e.iface))
        .map(|e| e.node)
        .collect()
}

/// Får en gäst gå från `old` till `new`? Båda är värdens riktiga ritning. Det som nådde värdens nät
/// före eller når det efter får inte ändras (utom en enhets läge), och inget nytt får dit.
pub fn check(old: &Topology, new: &Topology) -> Result<(), String> {
    let (before, after) = (reach(old), reach(new));
    if !after.nodes.is_subset(&before.nodes) || !after.links.is_subset(&before.links) {
        return Err(DENIED.into());
    }
    // En RA från labbet ger datorn själv en adress och en väg.
    let advertised = |t: &Topology, r: &Reach| -> Vec<(NodeId, Vec<crate::model::RaServer>)> {
        let mut out: Vec<_> = t
            .nodes
            .iter()
            .filter(|n| !n.ns.ra.is_empty() && r.on_computer.contains(&n.id))
            .map(|n| (n.id, n.ns.ra.clone()))
            .collect();
        out.sort_by_key(|x| x.0);
        out
    };
    if advertised(old, &before) != advertised(new, &after) {
        return Err("Router advertisements på en switch når också värddatorn. Be värden göra det.".into());
    }
    let mut locked = before.nodes.clone();
    locked.extend(relay_targets(old, &before));
    locked.extend(relay_targets(new, &after));
    if locked.is_empty() && before.links.is_empty() {
        return Ok(());
    }
    let index = |t: &Topology| -> HashMap<NodeId, usize> {
        t.nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect()
    };
    let (old_at, new_at) = (index(old), index(new));
    for id in &locked {
        let same = match (old_at.get(id), new_at.get(id)) {
            (Some(&a), Some(&b)) => {
                let (a, b) = (&old.nodes[a], &new.nodes[b]);
                a == b || {
                    let mut moved = a.clone();
                    moved.pos = b.pos;
                    moved == *b
                }
            }
            _ => false,
        };
        if !same {
            return Err(DENIED.into());
        }
    }
    let by_id = |t: &Topology| -> HashMap<LinkId, usize> {
        t.links.iter().enumerate().map(|(i, l)| (l.id, i)).collect()
    };
    let (old_links, new_links) = (by_id(old), by_id(new));
    let mut ids: HashSet<LinkId> = old_links.keys().copied().collect();
    ids.extend(new_links.keys());
    for id in ids {
        let a = old_links.get(&id).map(|&i| &old.links[i]);
        let b = new_links.get(&id).map(|&i| &new.links[i]);
        if a == b {
            continue;
        }
        if before.links.contains(&id) {
            return Err(DENIED.into());
        }
        // Kabeln går till en låst enhet: bara den andra änden får ändras.
        let touches = [a, b]
            .iter()
            .flatten()
            .any(|l| locked.contains(&l.a.node) || locked.contains(&l.b.node));
        if touches {
            let (Some(a), Some(b)) = (a, b) else {
                return Err(DENIED.into());
            };
            let mut rest = a.clone();
            if !locked.contains(&a.a.node) {
                rest.a.iface = b.a.iface.clone();
            }
            if !locked.contains(&a.b.node) {
                rest.b.iface = b.b.iface.clone();
            }
            if rest != *b {
                return Err(DENIED.into());
            }
        }
    }
    // SD-WAN ändrar routrarna; rör det inte när någon router når värdens nät.
    if old.sdwan != new.sdwan
        && old
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Router && locked.contains(&n.id))
    {
        return Err(DENIED.into());
    }
    Ok(())
}
