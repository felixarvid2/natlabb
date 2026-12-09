//! DHCP i labben: server, relä och klient.
//!
//! - **Server:** `NsConfig::dhcp_servers` byggs som en `dnsmasq` per nod i
//!   nodens namnrymd (alla pooler i samma process, en `--dhcp-range` per
//!   gränssnitt), med `--port=0` (ingen DNS), egen lånefil, pid-fil och logg
//!   (`--log-dhcp`) under `RUN_DIR`. Den startas i bakgrunden när nätet byggs och
//!   stoppas när det rivs (`pkill -F <pidfil>`).
//! - **Relä:** `NsConfig::dhcp_relay` byggs som en egen `dnsmasq --dhcp-relay`.
//! - **Klient:** ett gränssnitt med `Iface::dhcp` får en DHCP-klient i
//!   namnrymden (`dhclient`, annars `udhcpc` eller `dhcpcd`, se `client_argv`).
//!
//! Lånen och DORA-stegen (Discover, Offer, Request, Ack) läses ur dnsmasqs
//! lånefil och logg med `parse_leases` och `parse_log`, så att GUI:t kan visa
//! aktiva lån och processen steg för steg.

use anyhow::Result;

use crate::model::{DhcpServer, Node};

/// Lånetid om `DhcpServer::lease_secs` är 0.
pub const DEFAULT_LEASE: u32 = 3600;
/// Mapp (som root) för pid-filer, lånefiler och loggar.
pub const RUN_DIR: &str = "/run/natlabb/dhcp";

/// Vilken DHCP-klient som finns på datorn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    Dhclient,
    Udhcpc,
    Dhcpcd,
}

/// Den DHCP-klient som finns installerad, i den ordningen, eller `None`.
pub fn installed_client() -> Option<Client> {
    todo!()
}

/// Sökvägar för nodens dnsmasq: (pid-fil, lånefil, logg).
pub fn server_paths(node: &str) -> (String, String, String) {
    let _ = node;
    todo!()
}

/// Sökvägar för en DHCP-klient på `iface` i `node`: (pid-fil, lånefil/logg).
pub fn client_paths(node: &str, iface: &str) -> (String, String) {
    let _ = (node, iface);
    todo!()
}

/// argv (körs som root, utan `ip netns exec`, som läggs till av planen) som
/// startar nodens DHCP-servrar i bakgrunden. `None` om noden inte har några.
pub fn server_argv(node: &Node) -> Option<Vec<String>> {
    let _ = node;
    todo!()
}

/// argv för nodens DHCP-relä, eller `None`.
pub fn relay_argv(node: &Node) -> Option<Vec<String>> {
    let _ = node;
    todo!()
}

/// argv som startar en DHCP-klient på `iface` (i bakgrunden, med pid-fil).
pub fn client_argv(client: Client, node: &str, iface: &str) -> Vec<String> {
    let _ = (client, node, iface);
    todo!()
}

/// argv som stoppar det `pidfile` pekar på (ignorera fel).
pub fn stop_argv(pidfile: &str) -> Vec<String> {
    let _ = pidfile;
    todo!()
}

/// Antal adresser i poolen, eller ett fel på svenska om den är ogiltig.
pub fn pool_size(s: &DhcpServer) -> Result<u32> {
    let _ = s;
    todo!()
}

/// Ett aktivt lån (rad i dnsmasqs lånefil).
#[derive(Clone, Debug, PartialEq)]
pub struct Lease {
    /// Unix-tid då lånet går ut (0 = aldrig).
    pub expires: u64,
    pub mac: String,
    pub ip: String,
    pub hostname: String,
}

pub fn parse_leases(text: &str) -> Vec<Lease> {
    let _ = text;
    todo!()
}

/// Ett steg i DHCP-processen, ur dnsmasqs logg (`--log-dhcp`).
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// Tiden som den står i loggen (t.ex. `Dec  9 10:12:01`), eller tom.
    pub time: String,
    pub kind: EventKind,
    pub iface: String,
    pub mac: String,
    /// Adressen som erbjuds/begärs/bekräftas, om den finns.
    pub ip: String,
    /// Raden som den stod i loggen.
    pub raw: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Discover,
    Offer,
    Request,
    Ack,
    Nak,
    Release,
    Inform,
    /// "no address available": poolen är slut.
    NoAddress,
    /// Annat (t.ex. relä).
    Other,
}

impl EventKind {
    /// Kort svensk förklaring av steget ("Klienten frågar efter en adress").
    pub fn explain(self) -> &'static str {
        todo!()
    }
}

pub fn parse_log(text: &str) -> Vec<Event> {
    let _ = text;
    todo!()
}
