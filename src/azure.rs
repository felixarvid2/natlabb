//! Azure via kommandoraden `az`.
//!
//! Användaren loggar in med `az login --use-device-code`, ser sina VM:ar
//! (`az vm list -d`) och kopplar en av dem till nätet i ritningen. Kopplingen
//! är en WireGuard-tunnel mellan den här datorn och Azure-VM:ens publika
//! adress, med en VXLAN-tunnel inuti. VXLAN-enheten på den här sidan hamnar
//! där en VM:s TAP skulle ha hamnat (i switchens brygga eller i en dators
//! namnrymd), så Azure-VM:en sitter i samma lager 2-nät som resten av labben
//! och kan pinga, ARP:a och få en labbadress (`AzureConfig::addrs`).
//!
//! Azure-sidan sätts upp utan SSH med `az vm run-command invoke`, som kör
//! `remote_script` som root inuti VM:en. Skriptet installerar WireGuard om det
//! behövs, skapar en egen nyckel, sätter upp `wg-natlabb` och `vx-natlabb`
//! med en systemd-tjänst (så att tunneln kommer tillbaka efter omstart) och
//! skriver ut sin publika nyckel som en rad `NATLABB_PUBKEY=<nyckel>`.
//! UDP-porten öppnas i VM:ens nätverkssäkerhetsgrupp med `az vm open-port`.
//! Ingenting av detta kostar pengar i Azure.
//!
//! Den här datorn är alltid den som ringer upp (WireGuard med
//! `persistent-keepalive`), så det fungerar bakom NAT, på ett hemnät och när
//! Nätlabb själv kör i en VM.
//!
//! Allt här körs som den vanliga användaren, aldrig som root: az sparar
//! inloggningen i `~/.azure`. Det som kräver root (WireGuard- och
//! VXLAN-enheterna på den här datorn) byggs av `plan.rs` som vanligt.
//!
//! För tester: miljövariabeln `NATLABB_AZ` pekar ut ett annat program än `az`
//! (se `tests/fake-az`), så hela flödet går att köra utan Azure-konto.

use std::path::PathBuf;

use anyhow::Result;

use crate::model::{AzureConfig, NodeId, Topology};

/// WireGuard-port i Azure-VM:en om `AzureConfig::port` är 0.
pub const DEFAULT_PORT: u16 = 51820;
/// Gränssnittens namn inuti Azure-VM:en.
pub const REMOTE_WG: &str = "wg-natlabb";
pub const REMOTE_VX: &str = "vx-natlabb";
/// Miljövariabel som ersätter `az` (tester).
pub const AZ_ENV: &str = "NATLABB_AZ";
/// MTU för VXLAN i tunneln: WireGuard (1420) minus VXLAN-huvudet (50).
pub const VX_MTU: u32 = 1370;

/// Inloggat konto och vald prenumeration (`az account show`).
#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub user: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub tenant_id: String,
}

/// En prenumeration (`az account list`).
#[derive(Clone, Debug, PartialEq)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub is_default: bool,
}

/// En VM i Azure (`az vm list -d`).
#[derive(Clone, Debug, PartialEq)]
pub struct AzVm {
    pub name: String,
    pub resource_group: String,
    pub location: String,
    pub size: String,
    /// `Linux` eller `Windows`. Bara Linux kan kopplas in.
    pub os_type: String,
    /// T.ex. `VM running`, `VM deallocated`.
    pub power_state: String,
    /// Tom om VM:en saknar publik adress.
    pub public_ip: String,
    pub private_ip: String,
}

impl AzVm {
    pub fn running(&self) -> bool {
        self.power_state.ends_with("running")
    }

    pub fn is_linux(&self) -> bool {
        self.os_type.eq_ignore_ascii_case("linux")
    }

    /// Varför VM:en inte kan kopplas in just nu, i klartext, eller `None`.
    pub fn problem(&self) -> Option<String> {
        todo!()
    }
}

/// Adresserna inuti WireGuard-tunneln för en Azure-nod: `local`/`remote` i
/// ett eget /30-nät under 10.254.0.0/16, räknat från nodens id, plus VNI och port.
#[derive(Clone, Debug, PartialEq)]
pub struct Overlay {
    /// Den här datorns adress i tunneln, t.ex. `10.254.3.1`.
    pub local: String,
    /// Azure-VM:ens adress i tunneln, t.ex. `10.254.3.2`.
    pub remote: String,
    /// Alltid 30.
    pub prefix: u8,
    /// VXLAN-id (VNI), 4200 + nodens id.
    pub vni: u32,
    /// UDP-port i Azure-VM:en.
    pub port: u16,
    /// WireGuard-gränssnittets namn på den här datorn (`wg-<nodnamn>`, högst 15 tecken).
    pub local_wg: String,
}

/// Overlay-adresser och namn för Azure-noden `node`.
pub fn overlay(t: &Topology, node: NodeId) -> Option<Overlay> {
    let _ = (t, node);
    todo!()
}

/// Programmet som körs som az (`$NATLABB_AZ` eller `az`).
pub fn az_cmd() -> PathBuf {
    todo!()
}

/// Finns az?
pub fn installed() -> bool {
    todo!()
}

/// Kommando (körs som root) som installerar az från Microsofts paketförråd.
pub fn install_argv() -> Vec<String> {
    todo!()
}

/// Kort förklaring, på svenska, av hur man installerar az för hand.
pub fn install_help() -> &'static str {
    todo!()
}

/// Inloggat konto, eller `None` om ingen är inloggad.
pub fn account() -> Result<Option<Account>> {
    todo!()
}

/// Vad en pågående inloggning visar just nu.
#[derive(Clone, Debug, PartialEq)]
pub enum LoginState {
    /// az har startat men inte visat koden än.
    Starting,
    /// Användaren ska öppna `url` och skriva `code`.
    Code { url: String, code: String },
    /// Klart.
    Done(Account),
    Failed(String),
}

/// En pågående `az login --use-device-code` (i en egen tråd).
pub struct LoginJob {
    // privata fält
}

impl LoginJob {
    /// Startar inloggningen.
    pub fn start() -> Result<LoginJob> {
        todo!()
    }

    /// Läget just nu (blockerar inte).
    pub fn state(&self) -> LoginState {
        todo!()
    }

    /// Avbryter (dödar az).
    pub fn cancel(&mut self) {
        todo!()
    }
}

pub fn logout() -> Result<()> {
    todo!()
}

pub fn subscriptions() -> Result<Vec<Subscription>> {
    todo!()
}

pub fn set_subscription(id: &str) -> Result<()> {
    let _ = id;
    todo!()
}

/// Alla VM:ar i prenumerationen (tom = den valda).
pub fn list_vms(subscription: &str) -> Result<Vec<AzVm>> {
    let _ = subscription;
    todo!()
}

/// Startar VM:en i Azure (`az vm start`). Tar en stund.
pub fn start_vm(cfg: &AzureConfig) -> Result<()> {
    let _ = cfg;
    todo!()
}

/// Stänger av och avallokerar VM:en (`az vm deallocate`), så att den inte kostar.
pub fn stop_vm(cfg: &AzureConfig) -> Result<()> {
    let _ = cfg;
    todo!()
}

/// Mappen med den här datorns WireGuard-nycklar (`~/.local/share/natlabb/azure`, 0700).
pub fn key_dir() -> PathBuf {
    todo!()
}

/// Filen med den privata nyckeln för en Azure-VM (en per prenumeration,
/// resursgrupp och VM). Läses av root när tunneln byggs.
pub fn local_key_path(cfg: &AzureConfig) -> PathBuf {
    let _ = cfg;
    todo!()
}

/// Skapar nyckelparet om det inte finns (`wg genkey`/`wg pubkey`, fil 0600)
/// och returnerar den publika nyckeln.
pub fn ensure_local_key(cfg: &AzureConfig) -> Result<String> {
    let _ = cfg;
    todo!()
}

/// Skriptet som `az vm run-command` kör som root i Azure-VM:en. Det ska gå
/// att köra flera gånger (ersätter en äldre uppsättning) och fungera på
/// Ubuntu, Debian, RHEL/Alma/Rocky och Azure Linux. Det skriver ut
/// `NATLABB_PUBKEY=<nyckel>` och `NATLABB_OK` när allt är klart.
pub fn remote_script(cfg: &AzureConfig, ov: &Overlay, local_pubkey: &str) -> String {
    let _ = (cfg, ov, local_pubkey);
    todo!()
}

/// Skriptet som tar bort allt `remote_script` satte upp.
pub fn remove_script() -> String {
    todo!()
}

/// Plockar ut stdout ur JSON-svaret från `az vm run-command invoke`.
pub fn parse_run_command(json: &str) -> Result<String> {
    let _ = json;
    todo!()
}

/// Det `connect` kom fram till.
#[derive(Clone, Debug, PartialEq)]
pub struct Connected {
    pub remote_pubkey: String,
    pub public_ip: String,
}

/// Förbereder Azure-sidan för noden `node`: skapar den lokala nyckeln,
/// hämtar VM:ens publika adress, öppnar UDP-porten och kör `remote_script`.
/// `progress` får korta svenska lägesrader ("Öppnar port 51820 …").
/// Anroparen sparar resultatet i nodens `AzureConfig` och bygger sedan nätet.
pub fn connect(t: &Topology, node: NodeId, progress: &dyn Fn(&str)) -> Result<Connected> {
    let _ = (t, node, progress);
    todo!()
}

/// Tar bort tunneln i Azure-VM:en och stänger porten igen.
pub fn disconnect(cfg: &AzureConfig, progress: &dyn Fn(&str)) -> Result<()> {
    let _ = (cfg, progress);
    todo!()
}
