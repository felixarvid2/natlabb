//! Styrning av det öppna programmet utifrån, för AI-assistenter via MCP
//! (`natlabb mcp`). Det grafiska programmet lyssnar på en Unix-socket som bara
//! användaren kan öppna; varje rad är en JSON-förfrågan och varje svar en rad.

use serde::{Deserialize, Serialize};

use crate::model::{NodeKind, Topology, VlanMode};

/// `$XDG_RUNTIME_DIR/natlabb/control.sock`, annars `/tmp/natlabb-<uid>/control.sock`.
pub fn socket_path() -> std::path::PathBuf {
    todo!()
}

/// En ändring av ritningen. Enheter anges med namn, så att en AI kan använda dem.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Edit {
    /// Lägg till en enhet. Namn och position väljs automatiskt om de saknas.
    AddDevice { kind: NodeKind, name: Option<String>, pos: Option<[f32; 2]> },
    RemoveDevice { name: String },
    RenameDevice { name: String, new_name: String },
    /// Dra en kabel. Gränssnittsnamnen väljs automatiskt om de saknas.
    Connect { a: String, b: String, a_iface: Option<String>, b_iface: Option<String> },
    /// Ta bort kabeln/kablarna mellan två enheter.
    Disconnect { a: String, b: String },
    /// Ändra gränssnittet `iface` på enheten `device` (fält som är `None` lämnas).
    SetInterface {
        device: String,
        iface: String,
        addrs: Option<Vec<String>>,
        mtu: Option<u32>,
        up: Option<bool>,
        vlan: Option<VlanMode>,
        bridged: Option<bool>,
    },
    /// Ändra enhetens inställningar (fält som är `None` lämnas).
    SetDevice {
        name: String,
        gateway: Option<String>,
        forwarding: Option<bool>,
        nft: Option<String>,
        /// Bara för VM: avbild ur katalogen, gästens adresser och gateway.
        vm_image: Option<String>,
        vm_addrs: Option<Vec<String>>,
        vm_gateway: Option<String>,
    },
    /// Ge alla gränssnitt utan adress en adress (`addressing::auto_address`).
    AutoAddress,
    /// Ersätt hela ritningen med en mall.
    LoadTemplate { id: String },
    /// Töm ritningen.
    Clear,
}

/// Förfrågningar från `natlabb mcp` till programmet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum Request {
    /// Ritningen som JSON, plus läget (byggt eller inte, direkt eller manuellt).
    GetNetwork,
    /// Gör ändringarna i ordning, som ett ångra-steg. I läget Bygg direkt byggs de sedan.
    Edit { edits: Vec<Edit> },
    /// Kontrollera ritningen (validate).
    Check,
    /// Bygg nu (i läget Bygg med knappen; i Bygg direkt väntar den tills bygget är klart).
    Build,
    /// Riv det byggda nätet.
    Teardown,
    /// Kör ett felsökningskommando i en enhet och vänta på svaret. Bara läsande
    /// kommandon är tillåtna (se `diag_allowed`).
    Diagnose { device: String, command: String },
    /// Starta en VM-enhet.
    StartVm { device: String },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Response {
    pub ok: bool,
    /// Svar på svenska som en människa (och en AI) kan läsa.
    pub message: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

/// Gör en ändring i ritningen. Returnerar en kort beskrivning på svenska.
/// Ren funktion, så den går att testa utan GUI.
pub fn apply_edit(_t: &mut Topology, _e: &Edit) -> anyhow::Result<String> {
    todo!()
}

/// Är kommandot ett tillåtet felsökningskommando? Tillåtna: `ping` (med `-c`
/// högst 10), `traceroute`, `tracepath`, `ip` med `-br`/`-s`/`-d` och
/// `addr|link|route|neigh` + `show`/`list` (eller utan verb), `bridge fdb|link|vlan show`,
/// `ovs-vsctl show|list-br|list-ports`, `ovs-appctl fdb/show`, `nft list ...`,
/// `tcpdump` med `-c` högst 50, `cat /proc/sys/net/...`, `sysctl net....` utan `-w`.
/// Returnerar argv om det är tillåtet, annars ett fel som förklarar varför.
pub fn diag_allowed(_command: &str) -> Result<Vec<String>, String> {
    todo!()
}

/// Programmets sida: lyssnar på socketen i en egen tråd.
pub struct ControlServer {
    // Implementationen väljer fälten.
}

/// En förfrågan som väntar på svar från programmet.
pub struct Pending {
    pub request: Request,
    // Implementationen väljer fälten.
}

impl Pending {
    /// Skickar svaret till klienten. Kan anropas senare (t.ex. när ett bygge är klart).
    pub fn reply(self, _r: Response) {
        todo!()
    }
}

impl ControlServer {
    /// Skapar socketen (rättigheter 0600, katalogen 0700) och börjar lyssna.
    /// Fel om ett annat Nätlabb redan lyssnar.
    pub fn start() -> anyhow::Result<ControlServer> {
        todo!()
    }

    /// Förfrågningar sedan förra anropet. Blockerar inte.
    pub fn poll(&self) -> Vec<Pending> {
        todo!()
    }

    /// Antal anslutna klienter (för att visa att en AI är ansluten).
    pub fn clients(&self) -> usize {
        todo!()
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {}
}

/// Klientens sida: skickar en förfrågan till det öppna programmet och väntar
/// på svaret (högst `timeout`).
pub fn call(_req: &Request, _timeout: std::time::Duration) -> anyhow::Result<Response> {
    todo!()
}
