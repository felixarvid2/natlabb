//! Datamodellens form: en liten del av `ietf-system`, `ietf-interfaces` och
//! `ietf-ip`, plus Nätlabbs egna VLAN och statiska rutter. NETCONF, RESTCONF
//! och gNMI läser samma tabell.
//!
//! Det gemensamma trädet är JSON enligt RFC 7951: ett namn får modulen framför
//! (`ietf-ip:ipv4`) bara där modulen byter.

/// `modul` och dess XML-namnrymd.
pub const MODULES: [(&str, &str, &str); 6] = [
    (
        "ietf-system",
        "urn:ietf:params:xml:ns:yang:ietf-system",
        "2014-08-06",
    ),
    (
        "ietf-interfaces",
        "urn:ietf:params:xml:ns:yang:ietf-interfaces",
        "2018-02-20",
    ),
    ("ietf-ip", "urn:ietf:params:xml:ns:yang:ietf-ip", "2018-02-22"),
    (
        "iana-if-type",
        "urn:ietf:params:xml:ns:yang:iana-if-type",
        "2017-01-19",
    ),
    ("natlabb-vlans", "urn:natlabb:yang:vlans", "2027-01-01"),
    ("natlabb-routing", "urn:natlabb:yang:routing", "2027-01-01"),
];

pub fn namespace(module: &str) -> &'static str {
    MODULES.iter().find(|m| m.0 == module).map_or("", |m| m.1)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Type {
    Str,
    Bool,
    Number,
    /// 64-bitarsräknare: text i JSON (RFC 7951).
    Counter,
    /// `modul:namn` (identityref).
    Identity,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Container,
    /// Nycklarnas namn.
    List(&'static [&'static str]),
    Leaf(Type),
    LeafList(Type),
}

#[derive(Debug)]
pub struct Schema {
    pub module: &'static str,
    pub name: &'static str,
    pub kind: Kind,
    /// Falskt för tillståndsdata, som bara går att läsa.
    pub config: bool,
    pub children: &'static [Schema],
}

const fn node(module: &'static str, name: &'static str, kind: Kind, children: &'static [Schema]) -> Schema {
    Schema {
        module,
        name,
        kind,
        config: true,
        children,
    }
}

const fn state(mut s: Schema) -> Schema {
    s.config = false;
    s
}

const IF: &str = "ietf-interfaces";
const IP: &str = "ietf-ip";
const VL: &str = "natlabb-vlans";
const RT: &str = "natlabb-routing";

const fn leaf(module: &'static str, name: &'static str, t: Type) -> Schema {
    node(module, name, Kind::Leaf(t), &[])
}

const ADDRESS: &[Schema] = &[leaf(IP, "ip", Type::Str), leaf(IP, "prefix-length", Type::Number)];
const ADDRESSES: &[Schema] = &[node(IP, "address", Kind::List(&["ip"]), ADDRESS)];

const SWITCHPORT: &[Schema] = &[
    leaf(VL, "mode", Type::Str),
    leaf(VL, "access-vlan", Type::Number),
    node(VL, "trunk-vlans", Kind::LeafList(Type::Number), &[]),
];

const fn counter(name: &'static str) -> Schema {
    state(leaf(IF, name, Type::Counter))
}

const STATISTICS: &[Schema] = &[
    counter("in-octets"),
    counter("in-unicast-pkts"),
    counter("in-discards"),
    counter("in-errors"),
    counter("out-octets"),
    counter("out-unicast-pkts"),
    counter("out-discards"),
    counter("out-errors"),
];

const INTERFACE: &[Schema] = &[
    leaf(IF, "name", Type::Str),
    leaf(IF, "description", Type::Str),
    leaf(IF, "type", Type::Identity),
    leaf(IF, "enabled", Type::Bool),
    node(IP, "ipv4", Kind::Container, ADDRESSES),
    node(IP, "ipv6", Kind::Container, ADDRESSES),
    node(VL, "switchport", Kind::Container, SWITCHPORT),
    state(leaf(IF, "oper-status", Type::Str)),
    state(leaf(IF, "phys-address", Type::Str)),
    state(node(IF, "statistics", Kind::Container, STATISTICS)),
];

const VLAN: &[Schema] = &[leaf(VL, "id", Type::Number), leaf(VL, "name", Type::Str)];

const ROUTE: &[Schema] = &[
    leaf(RT, "prefix", Type::Str),
    leaf(RT, "next-hop", Type::Str),
    leaf(RT, "interface", Type::Str),
];

const TOP: &[Schema] = &[
    node(
        "ietf-system",
        "system",
        Kind::Container,
        &[leaf("ietf-system", "hostname", Type::Str)],
    ),
    node(
        IF,
        "interfaces",
        Kind::Container,
        &[node(IF, "interface", Kind::List(&["name"]), INTERFACE)],
    ),
    node(
        VL,
        "vlans",
        Kind::Container,
        &[node(VL, "vlan", Kind::List(&["id"]), VLAN)],
    ),
    node(
        RT,
        "static-routes",
        Kind::Container,
        &[node(RT, "route", Kind::List(&["prefix", "next-hop"]), ROUTE)],
    ),
];

/// Roten (utan namn): barnen är modulernas toppnoder.
pub static ROOT: Schema = node("", "", Kind::Container, TOP);

impl Schema {
    /// Nyckeln i JSON-trädet, sedd från en förälder i `parent`.
    pub fn key(&self, parent: &str) -> String {
        if self.module == parent {
            self.name.to_string()
        } else {
            format!("{}:{}", self.module, self.name)
        }
    }

    /// Barnet som heter `name`, med eller utan modulnamn framför.
    pub fn child(&'static self, name: &str) -> Option<&'static Schema> {
        let (module, name) = match name.split_once(':') {
            Some((m, n)) => (Some(m), n),
            None => (None, name),
        };
        self.children
            .iter()
            .find(|c| c.name == name && module.is_none_or(|m| m == c.module))
    }

    pub fn keys(&self) -> &'static [&'static str] {
        match self.kind {
            Kind::List(k) => k,
            _ => &[],
        }
    }
}
