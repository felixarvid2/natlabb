//! Läser av nätets verkliga tillstånd: routingtabeller, MAC-adresstabeller,
//! ARP-tabeller, gränssnitt, vidarebefordran och brandväggsregler.
//!
//! Allt här är läsande. Kommandona körs som root av anroparen (GUI:t via
//! `Executor::run_blocking`, CLI:t direkt), så modulen bygger argv och tolkar
//! utdata; `collect` tar emot en körare så att den går att testa utan root.

use std::collections::BTreeMap;

use anyhow::Result;

use crate::model::{Node, Topology};

/// Varifrån en rutt kommer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    /// Ansluten (`proto kernel`, nätet på ett eget gränssnitt).
    Connected,
    /// Statisk (`proto static` eller `boot`: lagd av Nätlabb eller för hand).
    Static,
    /// Dynamisk (`proto ospf`, `bgp`, `rip`, `zebra`, `bird`, `dhcp` ...).
    Dynamic,
    Other,
}

impl RouteKind {
    /// Kort svensk etikett: "ansluten", "statisk", "dynamisk", "annan".
    pub fn label(self) -> &'static str {
        todo!()
    }
}

/// En rad i en routingtabell (`ip -j route show table all`).
#[derive(Clone, Debug, PartialEq)]
pub struct RouteEntry {
    /// Destination med prefix, `default` för standardrutten.
    pub dst: String,
    /// Nästa hopp, tomt för anslutna nät.
    pub via: String,
    /// Utgående gränssnitt.
    pub dev: String,
    /// `proto` som ip visar det (kernel, static, boot, dhcp, ospf ...).
    pub proto: String,
    pub kind: RouteKind,
    pub src: String,
    pub metric: Option<u32>,
    /// `main`, `local` ... (bara `main` visas normalt).
    pub table: String,
}

/// argv för routingtabellen i `ns` (`None` = värdens).
pub fn routes_argv(ns: Option<&str>) -> Vec<String> {
    let _ = ns;
    todo!()
}

pub fn parse_routes(json: &str) -> Result<Vec<RouteEntry>> {
    let _ = json;
    todo!()
}

/// Typ av post i en MAC-adresstabell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdbKind {
    /// Inlärd från trafik.
    Dynamic,
    /// Inlagd för hand.
    Static,
    /// Switchens egen adress (portens egen MAC).
    Local,
}

/// En inlärd MAC-adress i en switch.
#[derive(Clone, Debug, PartialEq)]
pub struct FdbEntry {
    pub mac: String,
    pub vlan: Option<u16>,
    /// Porten (gränssnittet på switchen), t.ex. `v-pc1`.
    pub port: String,
    pub kind: FdbKind,
    /// Sekunder sedan adressen senast sågs, om det går att veta.
    pub age_secs: Option<u64>,
}

/// argv för switchens MAC-adresstabell: `bridge -j -s fdb show br <namn>`
/// för en Linuxbrygga, `ovs-appctl fdb/show <namn>` för Open vSwitch.
pub fn fdb_argv(switch: &Node) -> Vec<String> {
    let _ = switch;
    todo!()
}

/// Tolkar utdata från `fdb_argv` för `switch` (Linuxbrygga eller OVS).
/// Poster som hör till bryggan själv och multicast-adresser tas bort.
pub fn parse_fdb(switch: &Node, out: &str) -> Result<Vec<FdbEntry>> {
    let _ = (switch, out);
    todo!()
}

/// MAC-adresser som har bytt port mellan två avläsningar: (mac, vlan, från, till).
pub fn fdb_moves(old: &[FdbEntry], new: &[FdbEntry]) -> Vec<(String, Option<u16>, String, String)> {
    let _ = (old, new);
    todo!()
}

/// En post i ARP-tabellen (`ip -j neigh`).
#[derive(Clone, Debug, PartialEq)]
pub struct NeighEntry {
    pub ip: String,
    pub mac: String,
    pub dev: String,
    /// REACHABLE, STALE, FAILED ...
    pub state: String,
}

pub fn neigh_argv(ns: Option<&str>) -> Vec<String> {
    let _ = ns;
    todo!()
}

pub fn parse_neigh(json: &str) -> Result<Vec<NeighEntry>> {
    let _ = json;
    todo!()
}

/// Ett gränssnitt som det ser ut just nu (`ip -j addr show`).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct LinkInfo {
    pub name: String,
    /// Administrativt uppe (`UP`-flaggan).
    pub admin_up: bool,
    /// Bärare finns (`LOWER_UP` / operstate UP eller UNKNOWN).
    pub oper_up: bool,
    /// IPv4-adresser med prefix.
    pub addrs: Vec<String>,
    pub mtu: u32,
    pub mac: String,
    /// Bryggan gränssnittet sitter i, om någon.
    pub master: String,
}

pub fn links_argv(ns: Option<&str>) -> Vec<String> {
    let _ = ns;
    todo!()
}

pub fn parse_links(json: &str) -> Result<Vec<LinkInfo>> {
    let _ = json;
    todo!()
}

/// Allt som lästs av i en namnrymd.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct NsState {
    pub links: Vec<LinkInfo>,
    pub routes: Vec<RouteEntry>,
    pub neigh: Vec<NeighEntry>,
    /// `net.ipv4.ip_forward`, om det gick att läsa.
    pub forwarding: Option<bool>,
    /// `nft list ruleset`, tom om inga regler.
    pub nft: String,
}

/// Nätets tillstånd just nu.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct LiveState {
    /// Nyckel: namnrymdens namn, `""` för värdens egen.
    pub ns: BTreeMap<String, NsState>,
    /// Nyckel: switchens namn.
    pub fdb: BTreeMap<String, Vec<FdbEntry>>,
    /// Namnrymder som modellen har men som inte finns (nätet är inte byggt).
    pub missing_ns: Vec<String>,
}

/// Kör kommandon som root och returnerar stdout (eller ett fel).
pub type Runner<'a> = dyn Fn(&[String]) -> Result<String> + 'a;

/// Läser av allt för nätet `t`: varje namnrymd som modellen skapar (och
/// värdens egen om någon nod ligger där) och varje switch. Fel i enskilda
/// kommandon ger tomma fält, inte ett fel för helheten.
pub fn collect(t: &Topology, run: &Runner) -> LiveState {
    let _ = (t, run);
    todo!()
}
