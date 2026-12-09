//! Paketfångst: Wireshark direkt från ritningen och fångst till PCAP-fil.
//!
//! Wireshark körs som den vanliga användaren och läser från en namngiven
//! pipe (FIFO) i användarens runtime-mapp. `tcpdump` körs som root i rätt
//! namnrymd och skriver till pipen (`-U -w <fifo>`). Stängs Wireshark får
//! tcpdump SIGPIPE och avslutas; stoppas fångsten i Nätlabb dödas tcpdump.
//! Så behöver Wireshark inga extra rättigheter.
//!
//! Fångst till fil: tcpdump skriver PCAP och visar samtidigt paketen som
//! text i Fångst-fliken (`tcpdump -U -w - | tee FIL | tcpdump -r - -nl`).
//! Filen får användaren som ägare efteråt.

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::model::{LinkId, NodeId, Topology};

/// Paketet som innehåller Wireshark.
pub const WIRESHARK_PACKAGE: &str = "wireshark";

/// Finns Wireshark (`wireshark` i PATH)?
pub fn wireshark_installed() -> bool {
    todo!()
}

/// Var på en kabel det fångas: namnrymd (`None` = värdens) och gränssnitt.
#[derive(Clone, Debug, PartialEq)]
pub struct Point {
    pub ns: Option<String>,
    pub iface: String,
    /// Läsbar beskrivning, t.ex. "pc1 eth0 (mot br1)".
    pub label: String,
}

/// Fångstpunkten för änden på `node` av kabeln `link`, eller för kabeln som
/// helhet om `node` är `None` (då väljs en ände som säkert finns: en
/// L3-nods sida, annars switchporten).
pub fn point(t: &Topology, link: LinkId, node: Option<NodeId>) -> Option<Point> {
    let _ = (t, link, node);
    todo!()
}

/// Fångstpunkt för ett gränssnitt på en nod (t.ex. ett VLAN-subgränssnitt `eth0.10`).
pub fn iface_point(t: &Topology, node: NodeId, iface: &str) -> Option<Point> {
    let _ = (t, node, iface);
    todo!()
}

/// Kontrollerar ett fångstfilter (BPF, t.ex. `icmp or arp`, `port 67 or port 68`)
/// utan root: bara tillåtna tecken och ord. Tomt = allt.
pub fn check_capture_filter(filter: &str) -> Result<(), String> {
    let _ = filter;
    todo!()
}

/// Sökväg till en ny FIFO för en fångst (i `$XDG_RUNTIME_DIR/natlabb`, 0700).
pub fn fifo_path(tag: &str) -> PathBuf {
    let _ = tag;
    todo!()
}

/// Skapar FIFO:n (tar bort en gammal först).
pub fn make_fifo(path: &Path) -> Result<()> {
    let _ = path;
    todo!()
}

/// argv (som användaren) som startar Wireshark mot FIFO:n och börjar läsa
/// direkt, med fönstertitel och ett visningsfilter (tomt = inget).
pub fn wireshark_argv(fifo: &Path, title: &str, display_filter: &str) -> Vec<String> {
    let _ = (fifo, title, display_filter);
    todo!()
}

/// argv (som root) som fångar på `p` med `filter` och skriver till FIFO:n.
pub fn tcpdump_fifo_argv(p: &Point, filter: &str, fifo: &Path) -> Vec<String> {
    let _ = (p, filter, fifo);
    todo!()
}

/// argv (som root) som fångar på `p` till PCAP-filen `file` och samtidigt
/// skriver paketen som text på stdout. `owner` får filen efteråt.
pub fn tcpdump_pcap_argv(p: &Point, filter: &str, file: &Path, owner: Option<u32>) -> Vec<String> {
    let _ = (p, filter, file, owner);
    todo!()
}
