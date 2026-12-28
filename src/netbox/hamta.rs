//! Hämta: en ritning av det som finns i NetBox, eller nya adresser till en
//! ritning som redan finns. Ritningen byggs genom samma väg som importen av
//! inställningar (`crate::import`). Allt ur NetBox är opålitlig text.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::read::{Device, Fetched, Interface, split};
use crate::import::device::{self, CIf, Set};
use crate::import::parse::{Neighbor, canon};
use crate::import::{self, Import, Report};
use crate::model::{LinkId, MAX_IFNAME, NodeId, NodeKind, Topology};

/// Rollord som gör enheten till en dator och inte en router.
const HOSTS: [&str; 8] = [
    "server",
    "host",
    "pc",
    "client",
    "klient",
    "dator",
    "workstation",
    "desktop",
];

fn role_has(d: &Device, words: &[&str]) -> bool {
    d.role
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| words.iter().any(|h| w == *h || w.strip_suffix('s') == Some(h)))
}

/// Ett namn Nätlabb kan ge en enhet: högst 15 tecken av a-z, 0-9, `-` och `_`.
fn node_name(name: &str, taken: &mut HashSet<String>) -> String {
    let clean: String = name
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
    let base = match clean.trim_matches('-') {
        "" => "enhet".to_string(),
        s => s.to_string(),
    };
    let mut out = base.clone();
    let mut n = 2;
    while !taken.insert(out.to_ascii_lowercase()) {
        let tail = format!("-{n}");
        out = format!("{}{tail}", &base[..base.len().min(MAX_IFNAME - tail.len())]);
        n += 1;
    }
    out
}

/// Gränssnittets namn i den gemensamma formen (se [`CIf`]).
fn iface_canon(name: &str) -> String {
    if let Some(c) = canon(name) {
        return c;
    }
    let s: String = name
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .take(30)
        .collect();
    format!("ethernet-{s}")
}

/// `X.N` som (X, N).
fn sub(name: &str) -> Option<(&str, u16)> {
    let (parent, vid) = name.rsplit_once('.')?;
    let vid = vid.parse().ok().filter(|v| (1..=4094).contains(v))?;
    (!parent.is_empty()).then_some((parent, vid))
}

fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_IFNAME
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn addresses(f: &Fetched, i: &Interface, c: &mut CIf) {
    for a in f.addresses_on(i.id) {
        match split(&a.address) {
            Some((std::net::IpAddr::V4(ip), len)) => c.ips.push((ip, len)),
            Some((std::net::IpAddr::V6(ip), len)) if !ip.is_unicast_link_local() => {
                c.v6.push(format!("{ip}/{len}"))
            }
            _ => {}
        }
    }
}

/// Gör en ritning av det hämtade.
pub fn drawing(f: &Fetched) -> anyhow::Result<Import> {
    if f.devices.is_empty() {
        anyhow::bail!("Det finns inga enheter att rita där i NetBox.");
    }
    let mut report = Report::default();
    report.assumed.extend(f.notes.iter().cloned());
    if f.devices.len() > crate::import::parse::MAX_DEVICES {
        report.skipped.push(format!(
            "{} enheter togs inte med (högst {} enheter).",
            f.devices.len() - crate::import::parse::MAX_DEVICES,
            crate::import::parse::MAX_DEVICES
        ));
    }
    let mut taken = HashSet::new();
    let mut names: HashMap<u64, String> = HashMap::new();
    let mut by_nb: HashMap<String, String> = HashMap::new();
    for d in f.devices.iter().take(crate::import::parse::MAX_DEVICES) {
        let name = node_name(&d.name, &mut taken);
        if name != d.name {
            report
                .assumed
                .push(format!("{} heter {name} i ritningen.", d.name));
        }
        by_nb.insert(d.name.clone(), name.clone());
        names.insert(d.id, name);
    }
    let cabled: HashSet<u64> = f.cables.iter().flat_map(|c| [c.0.iface, c.1.iface]).collect();
    let vlan_names: BTreeMap<u16, &str> = f
        .vlans
        .iter()
        .filter(|v| !v.name.is_empty() && v.name != format!("VLAN{}", v.vid))
        .map(|v| (v.vid, v.name.as_str()))
        .collect();

    let mut devices = Vec::new();
    // Gränssnittets id och dess form, för kablarna.
    let mut canons: HashMap<u64, (String, String)> = HashMap::new();
    let mut unused = 0;
    let mut loopbacks = false;
    for d in f.devices.iter().take(crate::import::parse::MAX_DEVICES) {
        let name = names[&d.id].clone();
        let mut out = device::Device::new("netbox");
        out.src.name = name.clone();
        let is_switch = role_has(d, &["switch"]);
        let mine: Vec<&Interface> = f.interfaces.iter().filter(|i| i.device == d.id).collect();
        let parents: HashSet<&str> = mine.iter().filter_map(|i| sub(&i.name).map(|s| s.0)).collect();
        let mut seen: HashSet<String> = HashSet::new();
        let mut used_vlans = BTreeSet::new();
        for i in &mine {
            let has_address = f.addresses_on(i.id).next().is_some();
            let used = has_address
                || cabled.contains(&i.id)
                || i.mode.is_some()
                || parents.contains(i.name.as_str());
            if !used {
                unused += 1;
                continue;
            }
            let mut c = iface_canon(&i.name);
            while !seen.insert(c.clone()) {
                c.push('_');
            }
            if c.starts_with("loopback") {
                loopbacks |= has_address;
                continue;
            }
            canons.insert(i.id, (name.clone(), c.clone()));
            let physical = !c.contains('.') && !c.starts_with("vlan");
            let shown = i.name.clone();
            let Some(x) = out.iface(&c, &shown, 0) else {
                report
                    .skipped
                    .push(format!("{name}: för många gränssnitt, {shown} togs inte med"));
                continue;
            };
            addresses(f, i, x);
            x.mtu = i.mtu;
            x.shutdown = !i.enabled;
            x.desc = i.description.clone();
            x.wanted = cabled.contains(&i.id);
            // Ett undergränssnitt är routat: dess VLAN står i namnet, och läget
            // gör inte enheten till en switch.
            let mode = if sub(&c).is_some() {
                None
            } else {
                i.mode.as_deref()
            };
            match mode {
                Some("access") => {
                    x.switchport = true;
                    x.explicit_access = true;
                    x.access = i.untagged;
                    used_vlans.extend(i.untagged);
                }
                Some("tagged") | Some("tagged-all") => {
                    x.switchport = true;
                    x.trunk = true;
                    if mode == Some("tagged") {
                        let mut all = i.tagged_vlans.clone();
                        all.extend(i.untagged);
                        all.sort_unstable();
                        all.dedup();
                        used_vlans.extend(all.iter().copied());
                        x.allowed = Some(all);
                    }
                    x.native = i.untagged;
                    x.native_line = i.untagged.is_some();
                }
                _ => {
                    x.switchport = is_switch && physical && x.ips.is_empty() && x.v6.is_empty();
                    x.routed = !x.switchport && (!x.ips.is_empty() || !x.v6.is_empty());
                }
            }
            if let Some((_, vid)) = sub(&c) {
                x.encap = Some((vid, false));
                used_vlans.insert(vid);
            } else if physical && valid_ifname(&shown) && !x.switchport {
                out.src.hints.push((c.clone(), shown, String::new()));
            }
            if let Some(v) = canon_svi(&c) {
                used_vlans.insert(v);
            }
        }
        // Föräldern till ett undergränssnitt måste finnas.
        let missing: Vec<String> = out
            .ifs
            .iter()
            .filter_map(|i| i.parent().map(str::to_string))
            .filter(|p| !out.ifs.iter().any(|i| &i.canon == p))
            .collect();
        for p in missing {
            out.iface(&p, &p, 0);
        }
        for v in used_vlans {
            if let Some(n) = vlan_names.get(&v) {
                out.item(0, "vlan", Set::VlanName(v, n.to_string()));
            }
        }
        devices.push(out);
    }
    report.ignored = unused;
    if loopbacks {
        report.skipped.push("Loopback-adresser tas inte med.".into());
    }

    let mut neighbors = Vec::new();
    for (a, b) in &f.cables {
        let near = canons.get(&a.iface);
        let far = canons.get(&b.iface);
        for (mine, other, other_end) in [(near, far, b), (far, near, a)] {
            let Some((owner, local)) = mine else { continue };
            let (device, port) = match other {
                Some((d, c)) => (d.clone(), c.clone()),
                None => {
                    let d = by_nb.get(&other_end.device).unwrap_or(&other_end.device);
                    (d.clone(), iface_canon(&other_end.name))
                }
            };
            if device.is_empty() {
                continue;
            }
            neighbors.push(Neighbor {
                owner: owner.clone(),
                local: local.clone(),
                device,
                port,
                switch: false,
                router: false,
            });
        }
    }

    for (a, b, text) in guessed(f, &canons, &cabled) {
        neighbors.push(a);
        neighbors.push(b);
        report.assumed.push(text);
    }

    let hosts: HashSet<String> = f
        .devices
        .iter()
        .filter(|d| role_has(d, &HOSTS))
        .filter_map(|d| names.get(&d.id).cloned())
        .collect();
    let mut made = import::from_devices(devices, neighbors, report, "Import från NetBox");
    for n in &mut made.topo.nodes {
        if n.kind == NodeKind::Router && hosts.contains(&n.name) {
            n.kind = NodeKind::Pc;
            n.ns.forwarding = false;
        }
    }
    Ok(made)
}

/// Kablar som NetBox inte har men VLAN:et pekar ut: ett gränssnitt med en
/// adress i ett prefix med VLAN, och en ledig accessport i samma VLAN.
fn guessed(
    f: &Fetched,
    canons: &HashMap<u64, (String, String)>,
    cabled: &HashSet<u64>,
) -> Vec<(Neighbor, Neighbor, String)> {
    let free = |i: &&Interface| canons.contains_key(&i.id) && !cabled.contains(&i.id);
    let mut ports: BTreeMap<u16, Vec<&Interface>> = BTreeMap::new();
    for i in f.interfaces.iter().filter(free) {
        if i.mode.as_deref() == Some("access")
            && let Some(v) = i.untagged
        {
            ports.entry(v).or_default().push(i);
        }
    }
    let mut out = Vec::new();
    for i in f.interfaces.iter().filter(free) {
        if i.mode.is_some() || sub(&i.name).is_some() {
            continue;
        }
        let vlan = f.addresses_on(i.id).find_map(|a| {
            let (ip, _) = split(&a.address)?;
            f.prefixes
                .iter()
                .filter_map(|p| Some((p.vlan?.1, split(&p.prefix)?)))
                .find(|(_, (net, len))| super::read::network(ip, *len) == super::read::network(*net, *len))
                .map(|p| p.0)
        });
        let Some(port) = vlan.and_then(|v| ports.get_mut(&v)).and_then(|p| {
            let at = p.iter().position(|p| p.device != i.device)?;
            Some(p.remove(at))
        }) else {
            continue;
        };
        let end = |a: u64, b: u64| {
            let (owner, local) = canons[&a].clone();
            let (device, to) = canons[&b].clone();
            Neighbor {
                owner,
                local,
                device,
                port: to,
                switch: false,
                router: false,
            }
        };
        out.push((
            end(i.id, port.id),
            end(port.id, i.id),
            format!(
                "Kabeln mellan {} {} och {} {} är antagen (samma VLAN).",
                canons[&i.id].0, i.name, canons[&port.id].0, port.name
            ),
        ));
    }
    out
}

fn canon_svi(c: &str) -> Option<u16> {
    c.strip_prefix("vlan")?
        .parse()
        .ok()
        .filter(|v| (1..=4094).contains(v))
}

/// Ett gränssnitt i ritningen.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    node: NodeId,
    link: LinkId,
    sub: Option<u16>,
}

/// En ändring av adresserna i ritningen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub device: String,
    pub iface: String,
    pub old: Vec<String>,
    pub new: Vec<String>,
    target: Target,
}

impl Change {
    pub fn line(&self) -> String {
        let show = |v: &[String]| {
            if v.is_empty() {
                "ingen adress".to_string()
            } else {
                v.join(", ")
            }
        };
        format!(
            "{} {}: {} blir {}",
            self.device,
            self.iface,
            show(&self.old),
            show(&self.new)
        )
    }
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

fn same(a: &[String], b: &[String]) -> bool {
    let norm = |v: &[String]| {
        sorted(
            v.iter()
                .map(|s| super::read::normal(s).unwrap_or(s.clone()))
                .collect(),
        )
    };
    norm(a) == norm(b)
}

/// Adresserna som NetBox har för `old`: de familjer NetBox inte har behålls.
fn merged(old: &[String], nb: Vec<String>) -> Vec<String> {
    let v6 = |s: &String| s.contains(':');
    let mut out = nb;
    for family in [false, true] {
        if !out.iter().any(|a| v6(a) == family) {
            out.extend(old.iter().filter(|a| v6(a) == family).cloned());
        }
    }
    sorted(out)
}

/// Vilka adresser i ritningen som skiljer sig från NetBox, för enheter och
/// gränssnitt med samma namn. Ändrar ingenting.
pub fn changes(t: &Topology, f: &Fetched) -> (Vec<Change>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = f.notes.clone();
    for d in &f.devices {
        let Some(node) = t
            .nodes
            .iter()
            .find(|n| n.kind.has_netns() && n.name.eq_ignore_ascii_case(&d.name))
        else {
            continue;
        };
        for i in f.interfaces.iter().filter(|i| i.device == d.id) {
            let nb: Vec<String> = f.addresses_on(i.id).map(|a| a.address.clone()).collect();
            if nb.is_empty() {
                continue;
            }
            let find = |name: &str| {
                let ends = || {
                    t.links_of(node.id)
                        .filter_map(|l| Some((l.id, l.ends_for(node.id)?.0)))
                };
                ends()
                    .find(|(_, e)| e.iface.name.eq_ignore_ascii_case(name))
                    .or_else(|| {
                        ends().find(|(_, e)| {
                            let desc = e.iface.description.split(':').next().unwrap_or_default();
                            e.iface.description.eq_ignore_ascii_case(name) || desc.eq_ignore_ascii_case(name)
                        })
                    })
                    .or_else(|| {
                        ends().find(|(_, e)| canon(name).is_some() && canon(&e.iface.name) == canon(name))
                    })
            };
            let found = match find(&i.name) {
                Some((link, e)) => Some((
                    link,
                    None,
                    e.iface.name.clone(),
                    e.iface.addrs.clone(),
                    e.iface.dhcp,
                )),
                None => sub(&i.name).and_then(|(parent, vid)| {
                    let (link, e) = find(parent)?;
                    let s = e.iface.vlans.iter().find(|s| s.vid == vid)?;
                    Some((link, Some(vid), s.name(&e.iface.name), s.addrs.clone(), false))
                }),
            };
            let Some((link, vid, shown, old, dhcp)) = found else {
                notes.push(format!(
                    "{} {} har adresser i NetBox men finns inte i ritningen.",
                    node.name, i.name
                ));
                continue;
            };
            if dhcp {
                notes.push(format!(
                    "{} {shown} hämtar sin adress med DHCP och lämnas som den är.",
                    node.name
                ));
                continue;
            }
            let new = merged(&old, nb);
            if same(&old, &new) {
                continue;
            }
            out.push(Change {
                device: node.name.clone(),
                iface: shown,
                old,
                new,
                target: Target {
                    node: node.id,
                    link,
                    sub: vid,
                },
            });
        }
    }
    (out, notes)
}

/// Gör ändringarna. En ändring vars gamla värde inte längre stämmer hoppas
/// över. Svarar med antalet gjorda.
pub fn apply(t: &mut Topology, list: &[Change]) -> usize {
    let mut done = 0;
    for c in list {
        let Some(link) = t.link_mut(c.target.link) else {
            continue;
        };
        let end = if link.a.node == c.target.node {
            &mut link.a
        } else if link.b.node == c.target.node {
            &mut link.b
        } else {
            continue;
        };
        let addrs = match c.target.sub {
            None => &mut end.iface.addrs,
            Some(vid) => match end.iface.vlans.iter_mut().find(|s| s.vid == vid) {
                Some(s) => &mut s.addrs,
                None => continue,
            },
        };
        if *addrs == c.old {
            addrs.clone_from(&c.new);
            done += 1;
        }
    }
    done
}
