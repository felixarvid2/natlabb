//! Det som läses ur NetBox, och hur det hämtas för en site eller ett prefix.
//! Fälten är NetBox REST-API:s (3.7 och 4.x): från 4.2 står platsen för ett
//! prefix i `scope_type`/`scope_id`, före det i `site`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;

use super::client::{Client, encode};

/// Taggen på det Nätlabb har skapat.
pub const TAG: &str = "natlabb";
/// Så många värden i en fråga, så att adressen inte blir för lång.
const CHUNK: usize = 40;

/// Vad som ska hämtas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// En site med namn eller slug.
    Site(String),
    /// Ett prefix, t.ex. `10.20.0.0/16`.
    Prefix(String),
}

impl Scope {
    /// Exakt en av site och prefix.
    pub fn new(site: Option<&str>, prefix: Option<&str>) -> Result<Scope, String> {
        let clean = |s: Option<&str>| s.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        match (clean(site), clean(prefix)) {
            (Some(s), None) => Ok(Scope::Site(s)),
            (None, Some(p)) => {
                let (ip, len) = split(&p).ok_or("Prefixet ska skrivas som 10.0.0.0/16.")?;
                Ok(Scope::Prefix(network(ip, len)))
            }
            _ => Err("Välj antingen en site eller ett prefix.".into()),
        }
    }
}

/// `adress/längd`.
pub fn split(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (len <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, len))
}

/// Nätet som en adress ligger i, t.ex. `10.0.0.0/24`.
pub fn network(ip: IpAddr, len: u8) -> String {
    match ip {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
            format!("{}/{len}", std::net::Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0);
            format!("{}/{len}", std::net::Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

/// Adress och längd i fast form, för jämförelser.
pub fn normal(s: &str) -> Option<String> {
    let (ip, len) = split(s)?;
    Some(format!("{ip}/{len}"))
}

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect()
}

fn id(v: &Value) -> u64 {
    v["id"].as_u64().unwrap_or(0)
}

/// Ett valfält: `{"value": "active", "label": ...}`.
fn choice(v: &Value) -> Option<String> {
    v["value"].as_str().map(str::to_string)
}

fn tagged(v: &Value) -> bool {
    v["tags"]
        .as_array()
        .is_some_and(|t| t.iter().any(|t| t["slug"] == TAG))
}

fn vid(v: &Value) -> Option<u16> {
    v["vid"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|v| (1..=4094).contains(v))
}

/// Ett nätverksnamn utan VRF? Nätlabb rör bara den vanliga tabellen.
fn global(v: &Value) -> bool {
    v["vrf"].is_null()
}

#[derive(Clone, Debug, PartialEq)]
pub struct Named {
    pub id: u64,
    pub name: String,
    pub slug: String,
}

impl Named {
    fn parse(v: &Value) -> Named {
        let name = [&v["name"], &v["model"], &v["display"]]
            .into_iter()
            .map(text)
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        Named {
            id: id(v),
            name,
            slug: text(&v["slug"]),
        }
    }

    pub fn matches(&self, wanted: &str) -> bool {
        self.name.eq_ignore_ascii_case(wanted) || self.slug.eq_ignore_ascii_case(wanted)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Prefix {
    pub id: u64,
    pub prefix: String,
    pub global: bool,
    pub site: Option<u64>,
    /// Platsen är något annat än en site (region, grupp, plats).
    pub other_scope: bool,
    pub vlan: Option<(u64, u16)>,
    pub tagged: bool,
}

impl Prefix {
    pub fn parse(v: &Value, scoped: bool) -> Prefix {
        let (site, other_scope) = if scoped {
            match v["scope_type"].as_str() {
                Some("dcim.site") => (v["scope_id"].as_u64(), false),
                Some(_) => (None, true),
                None => (None, false),
            }
        } else {
            (v["site"]["id"].as_u64(), false)
        };
        Prefix {
            id: id(v),
            prefix: normal(&text(&v["prefix"])).unwrap_or_default(),
            global: global(v),
            site,
            other_scope,
            vlan: vid(&v["vlan"]).map(|vid| (id(&v["vlan"]), vid)),
            tagged: tagged(v),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Vlan {
    pub id: u64,
    pub vid: u16,
    pub name: String,
    pub site: Option<u64>,
    pub group: bool,
    pub tagged: bool,
}

impl Vlan {
    pub fn parse(v: &Value) -> Vlan {
        Vlan {
            id: id(v),
            vid: vid(v).unwrap_or(0),
            name: text(&v["name"]),
            site: v["site"]["id"].as_u64(),
            group: !v["group"].is_null(),
            tagged: tagged(v),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Address {
    pub id: u64,
    /// `adress/längd` i fast form.
    pub address: String,
    pub global: bool,
    /// Gränssnittet (`dcim.interface`) adressen sitter på.
    pub iface: Option<u64>,
    /// Enheten det gränssnittet hör till.
    pub device: Option<u64>,
    /// Kopplad till något annat än ett gränssnitt på en enhet.
    pub other_assigned: bool,
    pub tagged: bool,
}

impl Address {
    pub fn parse(v: &Value) -> Address {
        let kind = v["assigned_object_type"].as_str();
        let on_iface = kind == Some("dcim.interface");
        Address {
            id: id(v),
            address: normal(&text(&v["address"])).unwrap_or_default(),
            global: global(v),
            iface: on_iface.then(|| v["assigned_object_id"].as_u64()).flatten(),
            device: on_iface
                .then(|| v["assigned_object"]["device"]["id"].as_u64())
                .flatten(),
            other_assigned: kind.is_some() && !on_iface,
            tagged: tagged(v),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub id: u64,
    pub name: String,
    pub site: Option<u64>,
    /// Rollens namn och slug.
    pub role: String,
}

impl Device {
    pub fn parse(v: &Value) -> Device {
        // `role` från 3.6; `device_role` är det gamla namnet.
        let role = if v["role"].is_null() {
            &v["device_role"]
        } else {
            &v["role"]
        };
        Device {
            id: id(v),
            name: text(&v["name"]),
            site: v["site"]["id"].as_u64(),
            role: format!("{} {}", text(&role["slug"]), text(&role["name"])),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Interface {
    pub id: u64,
    pub device: u64,
    pub name: String,
    /// `access`, `tagged` eller `tagged-all`.
    pub mode: Option<String>,
    pub untagged: Option<u16>,
    pub tagged_vlans: Vec<u16>,
    pub enabled: bool,
    pub mtu: Option<u32>,
    pub description: String,
    pub tagged: bool,
}

impl Interface {
    pub fn parse(v: &Value) -> Interface {
        let mut tagged_vlans: Vec<u16> = v["tagged_vlans"]
            .as_array()
            .map(|a| a.iter().filter_map(vid).collect())
            .unwrap_or_default();
        tagged_vlans.sort_unstable();
        Interface {
            id: id(v),
            device: v["device"]["id"].as_u64().unwrap_or(0),
            name: text(&v["name"]),
            mode: choice(&v["mode"]),
            untagged: vid(&v["untagged_vlan"]),
            tagged_vlans,
            enabled: v["enabled"].as_bool().unwrap_or(true),
            mtu: v["mtu"].as_u64().and_then(|m| u32::try_from(m).ok()),
            description: text(&v["description"]),
            tagged: tagged(v),
        }
    }
}

/// En kabel mellan två gränssnitt: (id, enhetens namn, gränssnittets namn).
#[derive(Clone, Debug, PartialEq)]
pub struct CableEnd {
    pub iface: u64,
    pub device: String,
    pub name: String,
}

fn cable_end(terminations: &Value) -> Option<CableEnd> {
    let t = terminations
        .as_array()?
        .iter()
        .find(|t| t["object_type"] == "dcim.interface")?;
    Some(CableEnd {
        iface: t["object_id"].as_u64()?,
        device: text(&t["object"]["device"]["name"]),
        name: text(&t["object"]["name"]),
    })
}

/// Det som hämtats för en site eller ett prefix.
#[derive(Debug, Default)]
pub struct Fetched {
    pub site: Option<Named>,
    pub prefixes: Vec<Prefix>,
    pub vlans: Vec<Vlan>,
    pub devices: Vec<Device>,
    pub interfaces: Vec<Interface>,
    pub addresses: Vec<Address>,
    pub cables: Vec<(CableEnd, CableEnd)>,
    pub notes: Vec<String>,
}

impl Fetched {
    /// Adresserna på ett gränssnitt.
    pub fn addresses_on(&self, iface: u64) -> impl Iterator<Item = &Address> {
        self.addresses
            .iter()
            .filter(move |a| a.iface == Some(iface) && a.global)
    }

    pub fn summary(&self) -> String {
        format!(
            "{} prefix, {} adresser, {} VLAN, {} enheter, {} gränssnitt, {} kablar",
            self.prefixes.len(),
            self.addresses.len(),
            self.vlans.len(),
            self.devices.len(),
            self.interfaces.len(),
            self.cables.len()
        )
    }
}

/// Raderna för `path` med `key=värde` för varje värde, i flera omgångar.
pub fn by_values(client: &Client, path: &str, key: &str, values: &[String]) -> Result<Vec<Value>, String> {
    let mut rows = Vec::new();
    for chunk in values.chunks(CHUNK) {
        let query: Vec<String> = chunk.iter().map(|v| format!("{key}={}", encode(v))).collect();
        let sep = if path.contains('?') { '&' } else { '?' };
        rows.extend(client.list(&format!("{path}{sep}{}", query.join("&")))?);
        if rows.len() > super::client::MAX_ROWS {
            return Err("För många rader i NetBox. Välj en mindre site eller ett mindre prefix.".into());
        }
    }
    Ok(rows)
}

fn ids(set: impl IntoIterator<Item = u64>) -> Vec<String> {
    let set: BTreeSet<u64> = set.into_iter().filter(|i| *i != 0).collect();
    set.into_iter().map(|i| i.to_string()).collect()
}

/// Siten med det namnet eller den sluggen.
pub fn find_site(client: &Client, wanted: &str) -> Result<Named, String> {
    find_named(client, "/api/dcim/sites/", &["name__ie", "slug"], wanted)?
        .ok_or_else(|| format!("Det finns ingen site som heter \"{wanted}\" i NetBox."))
}

/// En rad med något av fälten lika med `wanted`.
pub fn find_named(client: &Client, path: &str, keys: &[&str], wanted: &str) -> Result<Option<Named>, String> {
    for key in keys {
        let rows = client.list(&format!("{path}?{key}={}", encode(wanted)))?;
        // En okänd fråga ger hela listan: kontrollera svaret.
        if let Some(n) = rows.iter().map(Named::parse).find(|n| n.matches(wanted)) {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// Namnen att välja bland i fönstret.
#[derive(Debug, Default, Clone)]
pub struct Choices {
    pub sites: Vec<Named>,
    pub roles: Vec<Named>,
    pub types: Vec<Named>,
}

pub fn choices(client: &Client) -> Result<Choices, String> {
    let get = |path: &str| -> Result<Vec<Named>, String> {
        Ok(client.list(path)?.iter().map(Named::parse).collect())
    };
    Ok(Choices {
        sites: get("/api/dcim/sites/")?,
        roles: get("/api/dcim/device-roles/")?,
        types: get("/api/dcim/device-types/")?,
    })
}

pub fn fetch(client: &Client, scope: &Scope) -> Result<Fetched, String> {
    let scoped = client.scoped();
    let mut f = Fetched::default();
    let prefix = |v: &Value| Prefix::parse(v, scoped);
    match scope {
        Scope::Site(name) => {
            let site = find_site(client, name)?;
            let q = format!("?site_id={}", site.id);
            f.prefixes = client
                .list(&format!("/api/ipam/prefixes/{q}"))?
                .iter()
                .map(prefix)
                .collect();
            f.vlans = client
                .list(&format!("/api/ipam/vlans/{q}"))?
                .iter()
                .map(Vlan::parse)
                .collect();
            f.devices = client
                .list(&format!("/api/dcim/devices/{q}"))?
                .iter()
                .map(Device::parse)
                .collect();
            f.cables = cables(&client.list(&format!("/api/dcim/cables/{q}"))?);
            let devices = ids(f.devices.iter().map(|d| d.id));
            f.interfaces = by_values(client, "/api/dcim/interfaces/", "device_id", &devices)?
                .iter()
                .map(Interface::parse)
                .collect();
            f.addresses = by_values(client, "/api/ipam/ip-addresses/", "device_id", &devices)?
                .iter()
                .map(Address::parse)
                .collect();
            f.site = Some(site);
        }
        Scope::Prefix(p) => {
            f.prefixes = client
                .list(&format!("/api/ipam/prefixes/?within_include={}", encode(p)))?
                .iter()
                .map(prefix)
                .collect();
            let within: Vec<Address> = client
                .list(&format!("/api/ipam/ip-addresses/?parent={}", encode(p)))?
                .iter()
                .map(Address::parse)
                .collect();
            let devices = ids(within.iter().filter_map(|a| a.device));
            f.devices = by_values(client, "/api/dcim/devices/", "id", &devices)?
                .iter()
                .map(Device::parse)
                .collect();
            f.interfaces = by_values(client, "/api/dcim/interfaces/", "device_id", &devices)?
                .iter()
                .map(Interface::parse)
                .collect();
            // Enheternas alla adresser, och de inom prefixet utan enhet.
            f.addresses = by_values(client, "/api/ipam/ip-addresses/", "device_id", &devices)?
                .iter()
                .map(Address::parse)
                .collect();
            let have: BTreeSet<u64> = f.addresses.iter().map(|a| a.id).collect();
            f.addresses
                .extend(within.into_iter().filter(|a| !have.contains(&a.id)));
            f.cables = cables(&by_values(client, "/api/dcim/cables/", "device_id", &devices)?);
            let mut vlans: BTreeMap<u64, Vlan> = BTreeMap::new();
            let wanted: BTreeSet<u16> = f
                .interfaces
                .iter()
                .flat_map(|i| i.untagged.into_iter().chain(i.tagged_vlans.iter().copied()))
                .collect();
            let by_id = ids(f.prefixes.iter().filter_map(|p| p.vlan.map(|v| v.0)));
            for v in by_values(client, "/api/ipam/vlans/", "id", &by_id)? {
                let v = Vlan::parse(&v);
                vlans.insert(v.id, v);
            }
            let missing: Vec<String> = wanted
                .iter()
                .filter(|w| !vlans.values().any(|v| v.vid == **w))
                .map(u16::to_string)
                .collect();
            for v in by_values(client, "/api/ipam/vlans/", "vid", &missing)? {
                let v = Vlan::parse(&v);
                vlans.insert(v.id, v);
            }
            f.vlans = vlans.into_values().collect();
        }
    }
    if f.addresses.iter().any(|a| !a.global) || f.prefixes.iter().any(|p| !p.global) {
        f.notes.push("Prefix och adresser i en VRF tas inte med.".into());
        f.prefixes.retain(|p| p.global);
    }
    if f.addresses.iter().any(|a| a.other_assigned) {
        f.notes
            .push("Adresser på virtuella maskiner och annat som inte är enheter tas inte med.".into());
    }
    Ok(f)
}

fn cables(rows: &[Value]) -> Vec<(CableEnd, CableEnd)> {
    rows.iter()
        .filter_map(|c| Some((cable_end(&c["a_terminations"])?, cable_end(&c["b_terminations"])?)))
        .collect()
}
