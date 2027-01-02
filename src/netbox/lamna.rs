//! Lämna: labbets adressplan till NetBox. Alltid först en torrkörning som
//! säger vad som skapas, ändras, redan är lika och krockar. Bara det som har
//! taggen `natlabb` ändras, och inget tas någonsin bort. Det som Nätlabb
//! skapar får taggen; får token inte skapa taggen skrivs ingenting.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use serde_json::{Map, Value, json};

use super::client::{Client, Method, encode};
use super::read::{
    self, Address, Device, Interface, Named, Prefix, TAG, Vlan, by_values, find_named, network, split,
};
use crate::model::{NodeKind, Topology, VlanMode};

/// Så många rader får en plan högst ha.
const MAX_ITEMS: usize = 3000;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options {
    /// Site som prefix, VLAN och enheter hör till. Tom = ingen.
    pub site: String,
    /// Roll och typ för nya enheter. Båda (och site) ger enheter och gränssnitt.
    pub role: String,
    pub device_type: String,
}

impl Options {
    pub fn devices(&self) -> bool {
        !self.role.is_empty() && !self.device_type.is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WantedIface {
    pub name: String,
    pub virtual_type: bool,
    pub mtu: Option<u32>,
    pub enabled: bool,
    /// `access` eller `tagged`.
    pub mode: Option<&'static str>,
    pub untagged: Option<u16>,
    pub tagged: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WantedAddress {
    /// `adress/längd`.
    pub address: String,
    pub device: String,
    pub iface: String,
}

/// Adressplanen i en ritning.
#[derive(Debug, Default)]
pub struct Wanted {
    /// VLAN och namnet användaren gett det.
    pub vlans: BTreeMap<u16, Option<String>>,
    /// Nät och det VLAN de går i.
    pub prefixes: BTreeMap<String, Option<u16>>,
    pub addresses: Vec<WantedAddress>,
    pub devices: BTreeMap<String, Vec<WantedIface>>,
    pub notes: Vec<String>,
}

/// En adress som inte ska lämnas: loopback, länklokal eller ogiltig.
fn skip_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_multicast(),
        IpAddr::V6(a) => {
            a.is_loopback() || a.is_unicast_link_local() || a.is_unspecified() || a.is_multicast()
        }
    }
}

impl Wanted {
    fn address(
        &mut self,
        text: &str,
        device: &str,
        iface: &str,
        vlan: Option<u16>,
        clash: &mut BTreeSet<String>,
    ) {
        let Some((ip, len)) = split(text) else { return };
        if skip_ip(ip) {
            return;
        }
        let address = format!("{ip}/{len}");
        let host = if ip.is_ipv4() { 32 } else { 128 };
        if len < host {
            let net = network(ip, len);
            let slot = self.prefixes.entry(net.clone()).or_insert(vlan);
            if *slot != vlan {
                if slot.is_some() && vlan.is_some() {
                    clash.insert(net);
                }
                *slot = slot.or(vlan);
            }
        }
        self.addresses.push(WantedAddress {
            address,
            device: device.to_string(),
            iface: iface.to_string(),
        });
    }

    /// Läser ritningens adressplan.
    pub fn of(t: &Topology) -> Wanted {
        let mut w = Wanted::default();
        let mut clash = BTreeSet::new();
        let mut dhcp = false;
        let mut vrf = false;
        for n in &t.nodes {
            for (vid, name) in &n.switch.vlan_names {
                if (1..=4094).contains(vid) && !name.trim().is_empty() {
                    w.vlans.insert(*vid, Some(name.trim().to_string()));
                }
            }
        }
        for l in &t.links {
            for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                let (Some(n), Some(p)) = (t.node(ep.node), t.node(peer.node)) else {
                    continue;
                };
                if n.kind.is_single_iface() {
                    continue;
                }
                let i = &ep.iface;
                let mut iface = WantedIface {
                    name: i.name.clone(),
                    mtu: i.mtu,
                    enabled: i.up,
                    ..Default::default()
                };
                if n.kind.is_switch() {
                    match &i.vlan {
                        VlanMode::Access(v) => {
                            iface.mode = Some("access");
                            iface.untagged = Some(*v);
                        }
                        VlanMode::Trunk(v) => {
                            iface.mode = Some("tagged");
                            iface.untagged = i.native_vlan;
                            iface.tagged = v.iter().copied().filter(|v| Some(*v) != i.native_vlan).collect();
                        }
                        VlanMode::None => {}
                    }
                    let used: Vec<u16> = iface.untagged.into_iter().chain(iface.tagged.clone()).collect();
                    for v in used {
                        if v != 1 {
                            w.vlans.entry(v).or_default();
                        }
                    }
                }
                // VLAN:et en adress på porten hamnar i bestäms av switchen i andra änden.
                let vlan = if p.kind.is_switch() {
                    match &peer.iface.vlan {
                        VlanMode::Access(v) => Some(*v),
                        VlanMode::Trunk(_) => peer.iface.native_vlan,
                        VlanMode::None => None,
                    }
                } else {
                    None
                }
                .filter(|v| *v != 1);
                if let Some(v) = vlan {
                    w.vlans.entry(v).or_default();
                }
                if n.kind.has_netns() {
                    dhcp |= i.dhcp;
                    if !i.vrf.is_empty() {
                        vrf = true;
                    } else if !i.dhcp {
                        for a in &i.addrs {
                            w.address(a, &n.name, &i.name, vlan, &mut clash);
                        }
                    }
                    for s in &i.vlans {
                        if !(1..=4094).contains(&s.vid) {
                            continue;
                        }
                        w.vlans.entry(s.vid).or_default();
                        let name = s.name(&i.name);
                        w.devices.entry(n.name.clone()).or_default().push(WantedIface {
                            name: name.clone(),
                            virtual_type: true,
                            mtu: s.mtu,
                            enabled: !s.down,
                            mode: Some("tagged"),
                            untagged: None,
                            tagged: vec![s.vid],
                        });
                        if !s.vrf.is_empty() {
                            vrf = true;
                            continue;
                        }
                        for a in &s.addrs {
                            w.address(a, &n.name, &name, Some(s.vid), &mut clash);
                        }
                    }
                }
                w.devices.entry(n.name.clone()).or_default().push(iface);
            }
        }
        for n in &t.nodes {
            if matches!(
                n.kind,
                NodeKind::Vm | NodeKind::Azure | NodeKind::Aws | NodeKind::External
            ) {
                continue;
            }
            w.devices.entry(n.name.clone()).or_default();
        }
        for net in clash {
            w.prefixes.insert(net.clone(), None);
            w.notes
                .push(format!("{net} används i flera VLAN och får inget VLAN i NetBox."));
        }
        if dhcp {
            w.notes
                .push("Gränssnitt med DHCP har ingen fast adress att lämna.".into());
        }
        if vrf {
            w.notes.push("Adresser i en VRF lämnas inte.".into());
        }
        w.addresses
            .sort_by(|a, b| (&a.device, &a.iface, &a.address).cmp(&(&b.device, &b.iface, &b.address)));
        w.addresses.dedup();
        for list in w.devices.values_mut() {
            list.sort_by(|a, b| a.name.cmp(&b.name));
            list.dedup_by(|a, b| a.name == b.name);
        }
        w
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Create,
    Change,
    Same,
    Conflict,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Create => "Skapas",
            Status::Change => "Ändras",
            Status::Same => "Redan lika",
            Status::Conflict => "Krockar",
        }
    }

    pub const ALL: [Status; 4] = [Status::Create, Status::Change, Status::Conflict, Status::Same];
}

/// Något som får sitt id först när det har skapats.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Ref {
    Vlan(u16),
    Device(String),
    Iface(String, String),
}

#[derive(Clone, Debug, PartialEq)]
struct Op {
    method: Method,
    path: String,
    body: Map<String, Value>,
    /// (fält, vad det pekar på, är fältet en lista).
    refs: Vec<(&'static str, Vec<Ref>, bool)>,
    /// Det nya objektets id heter så här.
    provides: Option<Ref>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub status: Status,
    pub kind: &'static str,
    pub name: String,
    pub detail: String,
    op: Option<Op>,
}

impl Item {
    pub fn line(&self) -> String {
        if self.detail.is_empty() {
            format!("{} {}", self.kind, self.name)
        } else {
            format!("{} {}: {}", self.kind, self.name, self.detail)
        }
    }
}

/// Torrkörningens resultat.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub items: Vec<Item>,
    pub notes: Vec<String>,
    /// Id för det som redan finns.
    known: HashMap<Ref, u64>,
}

impl Plan {
    pub fn count(&self, s: Status) -> usize {
        self.items.iter().filter(|i| i.status == s).count()
    }

    /// Finns något att skriva?
    pub fn writes(&self) -> bool {
        self.items.iter().any(|i| i.op.is_some())
    }

    pub fn summary(&self) -> String {
        format!(
            "Skapas {}, ändras {}, redan lika {}, krockar {}.",
            self.count(Status::Create),
            self.count(Status::Change),
            self.count(Status::Same),
            self.count(Status::Conflict)
        )
    }

    /// Hela listan som rader.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![self.summary()];
        for s in Status::ALL {
            let list: Vec<&Item> = self.items.iter().filter(|i| i.status == s).collect();
            if !list.is_empty() {
                out.push(format!("{}:", s.label()));
                out.extend(list.iter().map(|i| format!("  {}", i.line())));
            }
        }
        out.extend(self.notes.iter().map(|n| format!("Obs: {n}")));
        out
    }

    fn push(
        &mut self,
        status: Status,
        kind: &'static str,
        name: impl Into<String>,
        detail: impl Into<String>,
        op: Option<Op>,
    ) {
        self.items.push(Item {
            status,
            kind,
            name: name.into(),
            detail: detail.into(),
            op,
        });
    }
}

fn tags() -> Value {
    json!([{ "slug": TAG }])
}

fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn create(
    path: &str,
    body: Value,
    refs: Vec<(&'static str, Vec<Ref>, bool)>,
    provides: Option<Ref>,
) -> Option<Op> {
    let mut body = object(body);
    body.insert("tags".into(), tags());
    Some(Op {
        method: Method::Post,
        path: path.into(),
        body,
        refs,
        provides,
    })
}

fn patch(path: &str, id: u64, body: Value, refs: Vec<(&'static str, Vec<Ref>, bool)>) -> Option<Op> {
    Some(Op {
        method: Method::Patch,
        path: format!("{path}{id}/"),
        body: object(body),
        refs,
        provides: None,
    })
}

/// Ett ändrat objekt: de som har taggen ändras, andra är en krock.
fn differs(
    plan: &mut Plan,
    tagged: bool,
    kind: &'static str,
    name: String,
    what: Vec<String>,
    op: Option<Op>,
) {
    if tagged {
        plan.push(Status::Change, kind, name, what.join(", "), op);
    } else {
        plan.push(
            Status::Conflict,
            kind,
            name,
            format!("{}; inte skapad av Nätlabb, rörs inte", what.join(", ")),
            None,
        );
    }
}

struct Target {
    site: Option<Named>,
    role: Option<Named>,
    device_type: Option<Named>,
}

fn resolve(client: &Client, o: &Options) -> Result<Target, String> {
    let site = if o.site.is_empty() {
        None
    } else {
        Some(read::find_site(client, &o.site)?)
    };
    if (!o.role.is_empty() || !o.device_type.is_empty()) && (!o.devices() || site.is_none()) {
        return Err("Enheter lämnas bara när site, roll och typ alla är valda.".into());
    }
    let role = if o.role.is_empty() {
        None
    } else {
        Some(
            find_named(client, "/api/dcim/device-roles/", &["name__ie", "slug"], &o.role)?
                .ok_or_else(|| format!("Det finns ingen enhetsroll som heter \"{}\" i NetBox.", o.role))?,
        )
    };
    let device_type = if o.device_type.is_empty() {
        None
    } else {
        Some(
            find_named(
                client,
                "/api/dcim/device-types/",
                &["model__ie", "slug"],
                &o.device_type,
            )?
            .ok_or_else(|| {
                format!(
                    "Det finns ingen enhetstyp som heter \"{}\" i NetBox.",
                    o.device_type
                )
            })?,
        )
    };
    Ok(Target {
        site,
        role,
        device_type,
    })
}

/// Torrkörningen: jämför ritningen med det som finns. Ändrar ingenting.
pub fn plan(client: &Client, t: &Topology, o: &Options) -> Result<Plan, String> {
    let w = Wanted::of(t);
    let target = resolve(client, o)?;
    let mut p = Plan {
        notes: w.notes.clone(),
        ..Default::default()
    };
    if w.vlans.len() + w.prefixes.len() + w.addresses.len() + w.devices.len() > MAX_ITEMS {
        return Err("Ritningen har för många prefix, VLAN och adresser.".into());
    }
    vlans(client, &w, &target, &mut p)?;
    prefixes(client, &w, &target, &mut p)?;
    let ifaces = if target.role.is_some() {
        Some(devices(client, &w, &target, &mut p)?)
    } else {
        None
    };
    addresses(client, &w, ifaces.as_ref(), &mut p)?;

    // Taggen behövs bara om något skapas.
    if p.items
        .iter()
        .any(|i| i.op.as_ref().is_some_and(|o| o.method == Method::Post))
    {
        let found = client.list(&format!("/api/extras/tags/?slug={TAG}"))?;
        if !found.iter().any(|t| t["slug"] == TAG) {
            let op = Some(Op {
                method: Method::Post,
                path: "/api/extras/tags/".into(),
                body: object(json!({
                    "name": TAG,
                    "slug": TAG,
                    "description": "Skapat av Nätlabb",
                })),
                refs: Vec::new(),
                provides: None,
            });
            p.items.insert(
                0,
                Item {
                    status: Status::Create,
                    kind: "Tagg",
                    name: TAG.into(),
                    detail: "märker det Nätlabb skapar".into(),
                    op,
                },
            );
        }
    }
    Ok(p)
}

fn vlans(client: &Client, w: &Wanted, target: &Target, p: &mut Plan) -> Result<(), String> {
    let vids: Vec<String> = w.vlans.keys().map(u16::to_string).collect();
    let found: Vec<Vlan> = by_values(client, "/api/ipam/vlans/", "vid", &vids)?
        .iter()
        .map(Vlan::parse)
        .collect();
    let site = target.site.as_ref().map(|s| s.id);
    for (&vid, name) in &w.vlans {
        let same_vid = || found.iter().filter(|v| v.vid == vid && !v.group);
        let mut here: Vec<&Vlan> = same_vid().filter(|v| v.site == site).collect();
        if here.is_empty() {
            // Ett globalt VLAN duger i en site.
            here = same_vid().filter(|v| v.site.is_none()).collect();
        }
        here.sort_by_key(|v| (!v.tagged, name.as_deref().is_some_and(|n| n != v.name), v.id));
        let label = format!("{vid}");
        let Some(v) = here.first() else {
            let mut body = json!({
                "vid": vid,
                "name": name.clone().unwrap_or_else(|| format!("VLAN{vid}")),
                "status": "active",
            });
            if let Some(s) = site {
                body["site"] = json!(s);
            }
            let op = create("/api/ipam/vlans/", body, Vec::new(), Some(Ref::Vlan(vid)));
            p.push(
                Status::Create,
                "VLAN",
                label,
                name.clone().unwrap_or_default(),
                op,
            );
            continue;
        };
        p.known.insert(Ref::Vlan(vid), v.id);
        match name {
            Some(n) if *n != v.name => {
                let op = patch("/api/ipam/vlans/", v.id, json!({"name": n}), Vec::new());
                differs(
                    p,
                    v.tagged,
                    "VLAN",
                    label,
                    vec![format!("namnet {} blir {n}", v.name)],
                    op,
                );
            }
            _ => p.push(Status::Same, "VLAN", label, v.name.clone(), None),
        }
    }
    Ok(())
}

fn prefixes(client: &Client, w: &Wanted, target: &Target, p: &mut Plan) -> Result<(), String> {
    let scoped = client.scoped();
    let site = target.site.as_ref().map(|s| s.id);
    for (net, &vlan) in &w.prefixes {
        let mut found: Vec<Prefix> = client
            .list(&format!("/api/ipam/prefixes/?prefix={}", encode(net)))?
            .iter()
            .map(|v| Prefix::parse(v, scoped))
            .filter(|x| x.global && x.prefix == *net)
            .collect();
        found.sort_by_key(|x| (x.site != site, !x.tagged, x.id));
        let refs = |vlan: Option<u16>| -> Vec<(&'static str, Vec<Ref>, bool)> {
            vlan.map(|v| ("vlan", vec![Ref::Vlan(v)], false))
                .into_iter()
                .collect()
        };
        let place = |body: &mut Value| {
            if let Some(s) = site {
                if scoped {
                    body["scope_type"] = json!("dcim.site");
                    body["scope_id"] = json!(s);
                } else {
                    body["site"] = json!(s);
                }
            }
        };
        let vlan_text = vlan.map_or_else(String::new, |v| format!("VLAN {v}"));
        let Some(x) = found.first() else {
            let mut body = json!({"prefix": net, "status": "active"});
            place(&mut body);
            let op = create("/api/ipam/prefixes/", body, refs(vlan), None);
            p.push(Status::Create, "Prefix", net.clone(), vlan_text, op);
            continue;
        };
        let mut what = Vec::new();
        let mut body = json!({});
        let mut change_vlan = None;
        if let Some(v) = vlan
            && x.vlan.map(|x| x.1) != Some(v)
        {
            change_vlan = Some(v);
            what.push(match x.vlan {
                Some((_, old)) => format!("VLAN {old} blir {v}"),
                None => format!("får VLAN {v}"),
            });
        }
        if let Some(s) = &target.site
            && x.site != Some(s.id)
        {
            place(&mut body);
            what.push(if x.other_scope || x.site.is_some() {
                format!("hör till en annan plats, inte {}", s.name)
            } else {
                format!("får siten {}", s.name)
            });
        }
        if what.is_empty() {
            p.push(Status::Same, "Prefix", net.clone(), vlan_text, None);
        } else {
            let op = patch("/api/ipam/prefixes/", x.id, body, refs(change_vlan));
            differs(p, x.tagged, "Prefix", net.clone(), what, op);
        }
    }
    Ok(())
}

/// Gränssnitten som finns eller skapas, per (enhet, namn).
struct Ifaces {
    /// (enhet, gränssnitt) som finns, eller skapas av planen.
    known: BTreeSet<(String, String)>,
}

fn vlan_refs(i: &WantedIface) -> Vec<(&'static str, Vec<Ref>, bool)> {
    let mut refs = Vec::new();
    if let Some(v) = i.untagged {
        refs.push(("untagged_vlan", vec![Ref::Vlan(v)], false));
    }
    if !i.tagged.is_empty() {
        refs.push((
            "tagged_vlans",
            i.tagged.iter().map(|v| Ref::Vlan(*v)).collect(),
            true,
        ));
    }
    refs
}

fn devices(client: &Client, w: &Wanted, target: &Target, p: &mut Plan) -> Result<Ifaces, String> {
    let (Some(site), Some(role), Some(kind)) = (&target.site, &target.role, &target.device_type) else {
        return Err("Enheter lämnas bara när site, roll och typ alla är valda.".into());
    };
    let mut out = Ifaces {
        known: BTreeSet::new(),
    };
    for (name, ifaces) in &w.devices {
        let found = client
            .list(&format!(
                "/api/dcim/devices/?site_id={}&name__ie={}",
                site.id,
                encode(name)
            ))?
            .iter()
            .map(Device::parse)
            .find(|d| d.name.eq_ignore_ascii_case(name) && d.site == Some(site.id));
        let existing: Vec<Interface> = match &found {
            None => {
                let body = json!({
                    "name": name,
                    "device_type": kind.id,
                    "role": role.id,
                    "site": site.id,
                    "status": "active",
                });
                let op = create(
                    "/api/dcim/devices/",
                    body,
                    Vec::new(),
                    Some(Ref::Device(name.clone())),
                );
                p.push(
                    Status::Create,
                    "Enhet",
                    name.clone(),
                    format!("{}, {}", role.name, kind.name),
                    op,
                );
                Vec::new()
            }
            Some(d) => {
                p.known.insert(Ref::Device(name.clone()), d.id);
                p.push(
                    Status::Same,
                    "Enhet",
                    name.clone(),
                    "finns redan och ändras inte",
                    None,
                );
                client
                    .list(&format!("/api/dcim/interfaces/?device_id={}", d.id))?
                    .iter()
                    .map(Interface::parse)
                    .collect()
            }
        };
        for i in ifaces {
            out.known.insert((name.clone(), i.name.clone()));
            let label = format!("{name} {}", i.name);
            let key = Ref::Iface(name.clone(), i.name.clone());
            let Some(x) = existing.iter().find(|x| x.name.eq_ignore_ascii_case(&i.name)) else {
                let mut body = json!({
                    "name": i.name,
                    "type": if i.virtual_type { "virtual" } else { "1000base-t" },
                    "enabled": i.enabled,
                });
                if let Some(m) = i.mtu {
                    body["mtu"] = json!(m);
                }
                if let Some(m) = i.mode {
                    body["mode"] = json!(m);
                }
                let mut refs = vlan_refs(i);
                refs.push(("device", vec![Ref::Device(name.clone())], false));
                let op = create("/api/dcim/interfaces/", body, refs, Some(key));
                p.push(Status::Create, "Gränssnitt", label, vlan_text(i), op);
                continue;
            };
            p.known.insert(key, x.id);
            let mut what = Vec::new();
            let mut body = json!({});
            let mut refs = Vec::new();
            if let Some(mode) = i.mode {
                let mut old = x.tagged_vlans.clone();
                old.sort_unstable();
                let mut new = i.tagged.clone();
                new.sort_unstable();
                if x.mode.as_deref() != Some(mode) || x.untagged != i.untagged || old != new {
                    body["mode"] = json!(mode);
                    if i.untagged.is_none() {
                        body["untagged_vlan"] = Value::Null;
                    }
                    if i.tagged.is_empty() {
                        body["tagged_vlans"] = json!([]);
                    }
                    refs = vlan_refs(i);
                    what.push(format!("VLAN blir {}", vlan_text(i)));
                }
            }
            if let Some(m) = i.mtu
                && x.mtu != Some(m)
            {
                body["mtu"] = json!(m);
                what.push(format!("MTU blir {m}"));
            }
            if what.is_empty() {
                p.push(Status::Same, "Gränssnitt", label, "", None);
            } else {
                let op = patch("/api/dcim/interfaces/", x.id, body, refs);
                differs(p, x.tagged, "Gränssnitt", label, what, op);
            }
        }
    }
    Ok(out)
}

fn vlan_text(i: &WantedIface) -> String {
    let mut out = Vec::new();
    if let Some(v) = i.untagged {
        out.push(format!("otaggat VLAN {v}"));
    }
    if !i.tagged.is_empty() {
        let list: Vec<String> = i.tagged.iter().map(u16::to_string).collect();
        out.push(format!("taggade VLAN {}", list.join(", ")));
    }
    out.join(", ")
}

fn addresses(client: &Client, w: &Wanted, ifaces: Option<&Ifaces>, p: &mut Plan) -> Result<(), String> {
    let hosts: Vec<String> = w
        .addresses
        .iter()
        .filter_map(|a| Some(split(&a.address)?.0.to_string()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let found: Vec<Address> = by_values(client, "/api/ipam/ip-addresses/", "address", &hosts)?
        .iter()
        .map(Address::parse)
        .filter(|a| a.global)
        .collect();
    let mut uses: BTreeMap<IpAddr, usize> = BTreeMap::new();
    for a in &w.addresses {
        if let Some((ip, _)) = split(&a.address) {
            *uses.entry(ip).or_default() += 1;
        }
    }
    let mut reported = BTreeSet::new();
    for a in &w.addresses {
        let Some((ip, _)) = split(&a.address) else {
            continue;
        };
        let at = format!("{} {}", a.device, a.iface);
        if uses[&ip] > 1 {
            if reported.insert(ip) {
                p.push(
                    Status::Conflict,
                    "IP-adress",
                    a.address.clone(),
                    "står på flera ställen i ritningen; lämnas inte",
                    None,
                );
            }
            continue;
        }
        let key = (a.device.clone(), a.iface.clone());
        let assign = ifaces.is_some_and(|i| i.known.contains(&key));
        let iref = Ref::Iface(a.device.clone(), a.iface.clone());
        let refs = || vec![("assigned_object_id", vec![iref.clone()], false)];
        let mut same_ip: Vec<&Address> = found
            .iter()
            .filter(|x| split(&x.address).map(|s| s.0) == Some(ip))
            .collect();
        same_ip.sort_by_key(|x| (x.address != a.address, !x.tagged, x.id));
        let Some(x) = same_ip.first() else {
            let mut body = json!({"address": a.address, "status": "active"});
            if assign {
                body["assigned_object_type"] = json!("dcim.interface");
            }
            let op = create(
                "/api/ipam/ip-addresses/",
                body,
                if assign { refs() } else { Vec::new() },
                None,
            );
            p.push(Status::Create, "IP-adress", a.address.clone(), at, op);
            continue;
        };
        let mut what = Vec::new();
        let mut body = json!({});
        let mut new_refs = Vec::new();
        if x.address != a.address {
            body["address"] = json!(a.address);
            what.push(format!("{} blir {}", x.address, a.address));
        }
        if assign {
            let wanted = p.known.get(&iref).copied();
            if x.iface.is_none() || x.iface != wanted {
                body["assigned_object_type"] = json!("dcim.interface");
                new_refs = refs();
                what.push(if x.iface.is_some() || x.other_assigned {
                    format!("sitter på ett annat gränssnitt än {at}")
                } else {
                    format!("kopplas till {at}")
                });
            }
        }
        if what.is_empty() {
            p.push(Status::Same, "IP-adress", a.address.clone(), at, None);
        } else {
            let op = patch("/api/ipam/ip-addresses/", x.id, body, new_refs);
            differs(p, x.tagged, "IP-adress", a.address.clone(), what, op);
        }
    }
    Ok(())
}

/// Gör det planen säger. Stannar vid första felet; det som gjorts står i
/// svaret, och en ny körning tar vid (inget skapas två gånger).
pub fn execute(client: &Client, plan: &Plan) -> Result<Vec<String>, String> {
    let mut known = plan.known.clone();
    // Enheter som skapats nu: deras gränssnitt ur enhetstypen går att ta.
    let mut new_devices: BTreeSet<String> = BTreeSet::new();
    let mut done = Vec::new();
    for item in &plan.items {
        let Some(op) = &item.op else { continue };
        let fail = |e: String| {
            format!(
                "{}: {e}\nGjort före felet: {}.",
                item.line(),
                if done.is_empty() {
                    "ingenting".to_string()
                } else {
                    done.join("; ")
                }
            )
        };
        let mut body = op.body.clone();
        for (field, refs, list) in &op.refs {
            let ids: Option<Vec<u64>> = refs.iter().map(|r| known.get(r).copied()).collect();
            let ids = ids.ok_or_else(|| fail("det den hör till finns inte i NetBox".into()))?;
            let value = if *list { json!(ids) } else { json!(ids.first()) };
            body.insert((*field).to_string(), value);
        }
        let mut method = op.method;
        let mut path = op.path.clone();
        if let Some(Ref::Iface(device, name)) = &op.provides
            && new_devices.contains(device)
            && let Some(id) = known.get(&Ref::Device(device.clone()))
        {
            let rows = client
                .list(&format!("/api/dcim/interfaces/?device_id={id}"))
                .map_err(|e| fail(e.text))?;
            if let Some(x) = rows
                .iter()
                .map(Interface::parse)
                .find(|x| x.name.eq_ignore_ascii_case(name))
            {
                method = Method::Patch;
                path = format!("{path}{}/", x.id);
                for key in ["name", "type", "device"] {
                    body.remove(key);
                }
                known.insert(Ref::Iface(device.clone(), name.clone()), x.id);
            }
        }
        let answer = client.send(method, &path, &Value::Object(body)).map_err(|e| {
            if item.kind == "Tagg" {
                fail(format!(
                    "Taggen {TAG} finns inte och gick inte att skapa: {e} Skapa taggen {TAG} i \
                         NetBox eller ge token rätten att göra det. Inget annat skrevs."
                ))
            } else {
                fail(e.text)
            }
        })?;
        if method == Method::Post
            && let Some(provides) = &op.provides
        {
            let id = answer["id"]
                .as_u64()
                .ok_or_else(|| fail("svaret saknar id".into()))?;
            known.insert(provides.clone(), id);
            if let Ref::Device(d) = provides {
                new_devices.insert(d.clone());
            }
        }
        done.push(item.line());
    }
    Ok(done)
}
