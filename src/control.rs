//! Styrning av det öppna programmet utifrån, för AI-assistenter via MCP
//! (`natlabb mcp`). Det grafiska programmet lyssnar på en Unix-socket som bara
//! användaren kan öppna; varje rad är en JSON-förfrågan och varje svar en rad.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::model::{LinkId, MAX_IFNAME, NodeId, NodeKind, Topology, VlanMode};

/// Miljövariabeln som styr socketens plats (för tester och särskilda uppsättningar).
pub const SOCKET_ENV: &str = "NATLABB_CONTROL_SOCKET";

/// `$NATLABB_CONTROL_SOCKET` om den är satt, annars
/// `$XDG_RUNTIME_DIR/natlabb/control.sock`, annars `/tmp/natlabb-<uid>/control.sock`.
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os(SOCKET_ENV).filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d).join("natlabb").join("control.sock");
    }
    // SAFETY: getuid har inga förutsättningar.
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/tmp/natlabb-{uid}")).join("control.sock")
}

/// Klienten hittade ingen lyssnande socket: Nätlabb är inte öppet.
#[derive(Debug)]
pub struct NotRunning(pub PathBuf);

impl std::fmt::Display for NotRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Nätlabb är inte öppet (ingen som lyssnar på {})",
            self.0.display()
        )
    }
}

impl std::error::Error for NotRunning {}

/// `kind` får skrivas utan hänsyn till stora/små bokstäver: `pc`, `ovs_switch`, `OvsSwitch`.
fn de_kind<'de, D: serde::Deserializer<'de>>(d: D) -> Result<NodeKind, D::Error> {
    let s = String::deserialize(d)?;
    parse_kind(&s).ok_or_else(|| {
        let all: Vec<String> = NodeKind::ALL.iter().map(|k| format!("{k:?}")).collect();
        serde::de::Error::custom(format!("okänd enhetstyp \"{s}\"; giltiga: {}", all.join(", ")))
    })
}

pub fn parse_kind(s: &str) -> Option<NodeKind> {
    let norm: String = s
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .collect::<String>()
        .to_lowercase();
    NodeKind::ALL
        .iter()
        .copied()
        .find(|k| format!("{k:?}").to_lowercase() == norm)
}

/// En ändring av ritningen. Enheter anges med namn, så att en AI kan använda dem.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Edit {
    /// Lägg till en enhet. Namn och position väljs automatiskt om de saknas.
    AddDevice {
        #[serde(deserialize_with = "de_kind")]
        kind: NodeKind,
        name: Option<String>,
        pos: Option<[f32; 2]>,
    },
    RemoveDevice {
        name: String,
    },
    RenameDevice {
        name: String,
        new_name: String,
    },
    /// Dra en kabel. Gränssnittsnamnen väljs automatiskt om de saknas.
    Connect {
        a: String,
        b: String,
        a_iface: Option<String>,
        b_iface: Option<String>,
    },
    /// Ta bort kabeln/kablarna mellan två enheter.
    Disconnect {
        a: String,
        b: String,
    },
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
        /// Bara för Azure-VM: vilken VM i Azure enheten är. Byter man VM glöms
        /// den gamla anslutningen (publik nyckel och adress).
        azure_vm: Option<AzureVm>,
        /// Bara för Azure-VM: labbadresser inuti VM:en (`192.168.1.50/24`).
        azure_addrs: Option<Vec<String>>,
        /// Bara för Azure-VM: extra rutter inuti VM:en (`192.168.2.0/24 via 192.168.1.1`).
        azure_routes: Option<Vec<String>>,
        /// Bara för Azure-VM: UDP-port för WireGuard i VM:en (0 = standard).
        azure_port: Option<u16>,
    },
    /// Ge alla gränssnitt utan adress en adress (`addressing::auto_address`).
    AutoAddress,
    /// Ersätt hela ritningen med en mall.
    LoadTemplate {
        id: String,
    },
    /// Töm ritningen.
    Clear,
}

/// En VM i Azure, som den anges i `Edit::SetDevice`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AzureVm {
    /// Prenumerationens id eller namn. Tom/saknas = den som är vald i az.
    #[serde(default)]
    pub subscription: Option<String>,
    pub resource_group: String,
    pub vm_name: String,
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
    /// Är az installerat och vem är inloggad? Svar: `data` = `{installed, account}`
    /// där `account` är `null` om ingen är inloggad.
    AzureStatus,
    /// Användarens VM:ar i Azure (`data` = lista med `problem` per VM, `null` om den går att koppla in).
    AzureListVms {
        #[serde(default)]
        subscription: Option<String>,
    },
    /// Förbered Azure-sidan för en Azure-enhet, spara resultatet i ritningen och
    /// bygg. Svarar när det är klart eller har misslyckats (tar ungefär en minut).
    AzureConnect { device: String },
    /// Ta bort tunneln för en Azure-enhet (i Azure och här).
    AzureDisconnect { device: String },
    /// Starta VM:en i Azure.
    AzureStartVm { device: String },
    /// Stäng av och avallokera VM:en i Azure (kostar då inget).
    AzureStopVm { device: String },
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
pub fn apply_edit(t: &mut Topology, e: &Edit) -> anyhow::Result<String> {
    use anyhow::{anyhow, bail};
    match e {
        Edit::AddDevice { kind, name, pos } => {
            let name = match name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                Some(n) => {
                    check_name(n, kind.is_switch())?;
                    if t.nodes.iter().any(|x| x.name == n) {
                        bail!("Det finns redan en enhet som heter \"{n}\".");
                    }
                    Some(n.to_string())
                }
                None => None,
            };
            let pos = pos.unwrap_or_else(|| free_pos(t, *kind));
            let id = t.add_node(*kind, pos);
            if let Some(n) = name {
                t.node_mut(id).unwrap().name = n;
            }
            let n = t.node(id).unwrap();
            Ok(format!("La till {} \"{}\".", n.kind.label(), n.name))
        }
        Edit::RemoveDevice { name } => {
            let id = find_node(t, name)?;
            t.remove_node(id);
            Ok(format!("Tog bort \"{name}\" och dess kablar."))
        }
        Edit::RenameDevice { name, new_name } => {
            let id = find_node(t, name)?;
            let new_name = new_name.trim();
            let kind = t.node(id).unwrap().kind;
            check_name(new_name, kind.is_switch())?;
            if t.nodes.iter().any(|x| x.name == new_name && x.id != id) {
                bail!("Det finns redan en enhet som heter \"{new_name}\".");
            }
            t.node_mut(id).unwrap().name = new_name.to_string();
            if kind == NodeKind::External {
                // Ett befintligt gränssnitt heter som noden.
                for l in t.links.iter_mut() {
                    for ep in [&mut l.a, &mut l.b] {
                        if ep.node == id {
                            ep.iface.name = new_name.to_string();
                        }
                    }
                }
            }
            Ok(format!("Döpte om \"{name}\" till \"{new_name}\"."))
        }
        Edit::Connect {
            a,
            b,
            a_iface,
            b_iface,
        } => {
            let ia = find_node(t, a)?;
            let ib = find_node(t, b)?;
            if ia == ib {
                bail!("Kan inte koppla \"{a}\" till sig själv.");
            }
            let (ka, kb) = (t.node(ia).unwrap().kind, t.node(ib).unwrap().kind);
            if ka.is_single_iface() && kb.is_single_iface() {
                bail!(
                    "Två enheter av typen VM/Befintligt gränssnitt kan inte kopplas ihop; koppla via en switch."
                );
            }
            for (id, name, kind) in [(ia, a, ka), (ib, b, kb)] {
                if kind.is_single_iface() && t.links_of(id).next().is_some() {
                    bail!(
                        "\"{name}\" ({}) har bara ett gränssnitt och är redan kopplad.",
                        kind.label()
                    );
                }
            }
            if let Some(n) = a_iface {
                check_iface_name(t, ia, n)?;
            }
            if let Some(n) = b_iface {
                check_iface_name(t, ib, n)?;
            }
            let id = t.add_link(ia, ib);
            let l = t.link_mut(id).unwrap();
            if let Some(n) = a_iface {
                l.a.iface.name = n.trim().to_string();
            }
            if let Some(n) = b_iface {
                l.b.iface.name = n.trim().to_string();
            }
            Ok(format!(
                "Kopplade \"{a}\" ({}) till \"{b}\" ({}).",
                l.a.iface.name, l.b.iface.name
            ))
        }
        Edit::Disconnect { a, b } => {
            let ia = find_node(t, a)?;
            let ib = find_node(t, b)?;
            let ids: Vec<LinkId> = t
                .links
                .iter()
                .filter(|l| (l.a.node == ia && l.b.node == ib) || (l.a.node == ib && l.b.node == ia))
                .map(|l| l.id)
                .collect();
            if ids.is_empty() {
                bail!("Det finns ingen kabel mellan \"{a}\" och \"{b}\".");
            }
            for id in &ids {
                t.remove_link(*id);
            }
            Ok(format!(
                "Tog bort {} kabel/kablar mellan \"{a}\" och \"{b}\".",
                ids.len()
            ))
        }
        Edit::SetInterface {
            device,
            iface,
            addrs,
            mtu,
            up,
            vlan,
            bridged,
        } => {
            let id = find_node(t, device)?;
            let (lid, is_a) = find_end(t, id, iface)?;
            let target_node = {
                let l = t.link(lid).unwrap();
                if is_a { l.a.node } else { l.b.node }
            };
            let tkind = t.node(target_node).unwrap().kind;
            let mut parts = Vec::new();
            if let Some(a) = addrs {
                for x in a {
                    check_cidr(x)?;
                }
                if tkind.is_switch() {
                    bail!("Switchar har inga adresser; sätt adressen på datorn eller routern i andra änden.");
                }
                parts.push(format!(
                    "adresser {}",
                    if a.is_empty() {
                        "(inga)".into()
                    } else {
                        a.join(", ")
                    }
                ));
            }
            if let Some(m) = mtu {
                if !(68..=65535).contains(m) {
                    bail!("MTU {m} är orimlig (68-65535).");
                }
                parts.push(format!("MTU {m}"));
            }
            if vlan.is_some() && tkind != NodeKind::OvsSwitch {
                bail!(
                    "VLAN sätts på en port i en Open vSwitch-switch (typ OvsSwitch), inte på {}.",
                    tkind.label()
                );
            }
            if let Some(VlanMode::Access(v)) = vlan
                && !(1..=4094).contains(v)
            {
                bail!("VLAN-id {v} är ogiltigt (1-4094).");
            }
            if let Some(VlanMode::Trunk(vs)) = vlan
                && vs.iter().any(|v| !(1..=4094).contains(v))
            {
                bail!("VLAN-id i trunken måste vara 1-4094.");
            }
            let l = t.link_mut(lid).unwrap();
            let ep = if is_a { &mut l.a } else { &mut l.b };
            if let Some(a) = addrs {
                ep.iface.addrs = a.iter().map(|x| x.trim().to_string()).collect();
            }
            if let Some(m) = mtu {
                ep.iface.mtu = Some(*m);
            }
            if let Some(u) = up {
                ep.iface.up = *u;
                parts.push(if *u { "upp".into() } else { "nere".into() });
            }
            if let Some(v) = vlan {
                ep.iface.vlan = v.clone();
                parts.push(format!("VLAN {v:?}"));
            }
            if let Some(b) = bridged {
                ep.iface.bridged = *b;
                parts.push(if *b {
                    "kopplat till bryggan".into()
                } else {
                    "inte kopplat till bryggan".into()
                });
            }
            Ok(format!(
                "Ändrade {device} {iface}: {}.",
                if parts.is_empty() {
                    "inget".into()
                } else {
                    parts.join(", ")
                }
            ))
        }
        Edit::SetDevice {
            name,
            gateway,
            forwarding,
            nft,
            vm_image,
            vm_addrs,
            vm_gateway,
            azure_vm,
            azure_addrs,
            azure_routes,
            azure_port,
        } => {
            let id = find_node(t, name)?;
            let kind = t.node(id).unwrap().kind;
            if (gateway.is_some() || forwarding.is_some() || nft.is_some()) && !kind.has_netns() {
                bail!(
                    "Gateway, vidarebefordran och brandvägg gäller Pc, Router och Host, inte {}.",
                    kind.label()
                );
            }
            if (vm_image.is_some() || vm_addrs.is_some() || vm_gateway.is_some()) && kind != NodeKind::Vm {
                bail!(
                    "vm_image, vm_addrs och vm_gateway gäller bara en VM, inte {}.",
                    kind.label()
                );
            }
            if (azure_vm.is_some() || azure_addrs.is_some() || azure_routes.is_some() || azure_port.is_some())
                && kind != NodeKind::Azure
            {
                bail!(
                    "azure_vm, azure_addrs, azure_routes och azure_port gäller bara en Azure-VM, inte {}.",
                    kind.label()
                );
            }
            if let Some(v) = azure_vm
                && (v.resource_group.trim().is_empty() || v.vm_name.trim().is_empty())
            {
                bail!("azure_vm behöver resource_group och vm_name (se natlabb_azure_list_vms).");
            }
            if let Some(a) = azure_addrs {
                for x in a {
                    check_cidr(x)?;
                }
            }
            if let Some(r) = azure_routes {
                for x in r {
                    check_azure_route(x)?;
                }
            }
            if let Some(p) = azure_port
                && *p != 0
                && *p < 1024
            {
                bail!("Porten {p} är för låg; välj 1024-65535, eller 0 för standardporten.");
            }
            if let Some(g) = gateway
                && !g.trim().is_empty()
                && g.trim().parse::<std::net::IpAddr>().is_err()
            {
                bail!("Gatewayen \"{g}\" är ingen IP-adress.");
            }
            if let Some(g) = vm_gateway
                && !g.trim().is_empty()
                && g.trim().parse::<std::net::IpAddr>().is_err()
            {
                bail!("Gatewayen \"{g}\" är ingen IP-adress.");
            }
            if let Some(a) = vm_addrs {
                for x in a {
                    check_cidr(x)?;
                }
            }
            if let Some(img) = vm_image
                && !img.is_empty()
                && crate::vm::find_image(img).is_none()
            {
                let ids: Vec<&str> = crate::vm::catalog().iter().map(|i| i.id).collect();
                bail!("Okänd avbild \"{img}\". Finns: {}.", ids.join(", "));
            }
            let n = t.node_mut(id).unwrap();
            let mut parts = Vec::new();
            if let Some(g) = gateway {
                n.ns.gateway = g.trim().to_string();
                parts.push(format!("gateway \"{}\"", g.trim()));
            }
            if let Some(f) = forwarding {
                n.ns.forwarding = *f;
                parts.push(format!("vidarebefordran {}", if *f { "på" } else { "av" }));
            }
            if let Some(x) = nft {
                n.ns.nft = x.clone();
                parts.push(if x.trim().is_empty() {
                    "brandväggen tömd".into()
                } else {
                    "nya brandväggsregler".into()
                });
            }
            if let Some(i) = vm_image {
                n.vm.image = i.clone();
                parts.push(format!("avbild \"{i}\""));
            }
            if let Some(a) = vm_addrs {
                n.vm.addrs = a.iter().map(|x| x.trim().to_string()).collect();
                parts.push("gästens adresser".into());
            }
            if let Some(g) = vm_gateway {
                n.vm.gateway = g.trim().to_string();
                parts.push("gästens gateway".into());
            }
            if let Some(v) = azure_vm {
                let sub = v.subscription.as_deref().unwrap_or("").trim().to_string();
                let (rg, vm) = (v.resource_group.trim().to_string(), v.vm_name.trim().to_string());
                let a = &mut n.azure;
                if a.subscription != sub || a.resource_group != rg || a.vm_name != vm {
                    // En annan VM: den gamla anslutningen gäller inte längre.
                    a.remote_pubkey.clear();
                    a.public_ip.clear();
                }
                (a.subscription, a.resource_group, a.vm_name) = (sub, rg.clone(), vm.clone());
                parts.push(format!("Azure-VM {rg}/{vm}"));
            }
            if let Some(a) = azure_addrs {
                n.azure.addrs = a.iter().map(|x| x.trim().to_string()).collect();
                parts.push("Azure-VM:ens adresser".into());
            }
            if let Some(r) = azure_routes {
                n.azure.routes = r.iter().map(|x| x.trim().to_string()).collect();
                parts.push("Azure-VM:ens rutter".into());
            }
            if let Some(p) = azure_port {
                n.azure.port = *p;
                parts.push(format!("port {p}"));
            }
            Ok(format!(
                "Ändrade \"{name}\": {}.",
                if parts.is_empty() {
                    "inget".into()
                } else {
                    parts.join(", ")
                }
            ))
        }
        Edit::AutoAddress => {
            let done = crate::addressing::auto_address(t);
            if done.is_empty() {
                Ok("Alla gränssnitt hade redan adresser.".into())
            } else {
                Ok(format!("Satte adresser:\n{}", done.join("\n")))
            }
        }
        Edit::LoadTemplate { id } => {
            let all = crate::templates::all();
            let tpl = all.iter().find(|x| x.id == id).ok_or_else(|| {
                let ids: Vec<&str> = all.iter().map(|x| x.id).collect();
                anyhow!("Det finns ingen mall \"{id}\". Finns: {}.", ids.join(", "))
            })?;
            *t = (tpl.build)();
            Ok(format!(
                "Laddade mallen \"{}\" ({} enheter, {} kablar).",
                tpl.title,
                t.nodes.len(),
                t.links.len()
            ))
        }
        Edit::Clear => {
            *t = Topology::default();
            Ok("Tömde ritningen.".into())
        }
    }
}

fn find_node(t: &Topology, name: &str) -> anyhow::Result<NodeId> {
    let name = name.trim();
    if let Some(n) = t.nodes.iter().find(|n| n.name == name) {
        return Ok(n.id);
    }
    let names: Vec<&str> = t.nodes.iter().map(|n| n.name.as_str()).collect();
    if names.is_empty() {
        anyhow::bail!("Det finns ingen enhet som heter \"{name}\"; ritningen är tom.");
    }
    anyhow::bail!(
        "Det finns ingen enhet som heter \"{name}\". Finns: {}.",
        names.join(", ")
    )
}

/// Namn blir namnrymd, brygga eller TAP-enhet i kärnan, så håll dem enkla.
fn check_name(n: &str, is_switch: bool) -> anyhow::Result<()> {
    if n.is_empty() {
        anyhow::bail!("Namnet är tomt.");
    }
    if !n
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        anyhow::bail!("Namnet \"{n}\" får bara innehålla a-z, A-Z, 0-9, \"-\", \"_\" och \".\".");
    }
    if is_switch && n.len() > MAX_IFNAME {
        anyhow::bail!(
            "Switchens namn \"{n}\" är för långt (högst {MAX_IFNAME} tecken, eftersom det blir bryggans namn)."
        );
    }
    Ok(())
}

fn check_iface_name(t: &Topology, node: NodeId, name: &str) -> anyhow::Result<()> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_IFNAME || name.chars().any(|c| c.is_whitespace() || c == '/') {
        anyhow::bail!(
            "Gränssnittsnamnet \"{name}\" är ogiltigt (1-{MAX_IFNAME} tecken utan blanksteg eller snedstreck)."
        );
    }
    let n = t.node(node).unwrap();
    let taken = if n.netns().is_some() {
        t.links_of(node)
            .any(|l| l.ends_for(node).is_some_and(|(e, _)| e.iface.name == name))
    } else {
        t.used_ifnames_root().iter().any(|x| x == name)
    };
    if taken {
        anyhow::bail!("Gränssnittsnamnet \"{name}\" används redan på \"{}\".", n.name);
    }
    Ok(())
}

/// `MÅL via NÄSTA` eller bara `MÅL dev X`-lösa former; aldrig en standardrutt.
fn check_azure_route(s: &str) -> anyhow::Result<()> {
    let s = s.trim();
    let bad = || {
        anyhow::anyhow!(
            "Rutten \"{s}\" ska se ut som \"192.168.2.0/24 via 192.168.1.1\" (och får inte vara en standardrutt)."
        )
    };
    let w: Vec<&str> = s.split_whitespace().collect();
    let dest = *w.first().ok_or_else(bad)?;
    if dest == "default" || dest.starts_with("0.0.0.0/0") || dest.ends_with("/0") {
        return Err(bad());
    }
    check_cidr(dest).map_err(|_| bad())?;
    match w.as_slice() {
        [_] => Ok(()),
        [_, "via", gw] if gw.parse::<std::net::IpAddr>().is_ok() => Ok(()),
        _ => Err(bad()),
    }
}

fn check_cidr(s: &str) -> anyhow::Result<()> {
    let s = s.trim();
    let bad = || anyhow::anyhow!("\"{s}\" är ingen adress med prefix (t.ex. 10.0.0.5/24).");
    let (ip, len) = s.split_once('/').ok_or_else(bad)?;
    let ip: std::net::IpAddr = ip.parse().map_err(|_| bad())?;
    let len: u8 = len.parse().map_err(|_| bad())?;
    if len > if ip.is_ipv4() { 32 } else { 128 } {
        return Err(bad());
    }
    Ok(())
}

/// Hittar kabeländen att ändra för `iface` på enheten. För VM och befintliga
/// gränssnitt (som bara har ett gränssnitt) bor inställningarna på andra änden.
/// Returnerar (länk, är a-sidan).
fn find_end(t: &Topology, node: NodeId, iface: &str) -> anyhow::Result<(LinkId, bool)> {
    let n = t.node(node).unwrap();
    let iface = iface.trim();
    let mut have = Vec::new();
    for l in t.links_of(node) {
        let (mine, _) = l.ends_for(node).unwrap();
        have.push(mine.iface.name.clone());
        if mine.iface.name == iface {
            let mine_is_a = l.a.node == node;
            // Andra änden äger inställningarna när den här är en VM/ett kort.
            let target_is_a = if n.kind.is_single_iface() {
                !mine_is_a
            } else {
                mine_is_a
            };
            return Ok((l.id, target_is_a));
        }
    }
    if have.is_empty() {
        anyhow::bail!("\"{}\" har inga kablar och därmed inga gränssnitt än.", n.name);
    }
    anyhow::bail!(
        "\"{}\" har inget gränssnitt som heter \"{iface}\". Finns: {}.",
        n.name,
        have.join(", ")
    )
}

/// En ledig plats på ritytan: till höger om de befintliga enheterna, och en
/// ny rad om raden är full. Hoppar över platser som ligger för nära en annan enhet.
fn free_pos(t: &Topology, kind: NodeKind) -> [f32; 2] {
    // Som i Packet Tracer: routrar överst, switchar och värdar i mitten,
    // datorer och VM:ar längst ner. Då går kablarna snett mellan raderna
    // i stället för rakt igenom andra enheter.
    const DX: f32 = 180.0;
    const DY: f32 = 150.0;
    const RIGHT: f32 = 1500.0;
    let row = |k: NodeKind| match k {
        NodeKind::Router | NodeKind::External => 0,
        NodeKind::Switch | NodeKind::OvsSwitch | NodeKind::Host => 1,
        NodeKind::Pc | NodeKind::Vm | NodeKind::Azure => 2,
    };
    let base_y = 120.0 + row(kind) as f32 * DY;
    let max_x = t
        .nodes
        .iter()
        .filter(|n| (n.pos[1] - base_y).abs() < DY / 2.0)
        .map(|n| n.pos[0])
        .fold(f32::MIN, f32::max);
    let mut p = if max_x == f32::MIN {
        [160.0, base_y]
    } else {
        [max_x + DX, base_y]
    };
    if p[0] > RIGHT {
        let max_y = t.nodes.iter().map(|n| n.pos[1]).fold(f32::MIN, f32::max);
        p = [160.0, max_y + DY];
    }
    while t
        .nodes
        .iter()
        .any(|n| (n.pos[0] - p[0]).abs() < 140.0 && (n.pos[1] - p[1]).abs() < 110.0)
    {
        p[1] += DY;
    }
    p
}

/// Är kommandot ett tillåtet felsökningskommando? Tillåtna: `ping` (med `-c`
/// högst 10), `traceroute`, `tracepath`, `ip` med `-br`/`-s`/`-d` och
/// `addr|link|route|neigh` + `show`/`list` (eller utan verb), `bridge fdb|link|vlan show`,
/// `ovs-vsctl show|list-br|list-ports`, `ovs-appctl fdb/show`, `nft list ...`,
/// `tcpdump` med `-c` högst 50, `cat /proc/sys/net/...`, `sysctl net....` utan `-w`.
/// Returnerar argv om det är tillåtet, annars ett fel som förklarar varför.
pub fn diag_allowed(command: &str) -> Result<Vec<String>, String> {
    let argv = shell_words::split(command).map_err(|e| format!("Kommandot gick inte att tolka: {e}."))?;
    let Some(prog) = argv.first() else {
        return Err("Kommandot är tomt.".into());
    };
    for a in &argv {
        if !safe_word(a) {
            return Err(format!(
                "\"{a}\" innehåller tecken som inte är tillåtna (skalsyntax som ; | & > $ och citattecken kan inte användas)."
            ));
        }
    }
    let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
    let ok = match prog.as_str() {
        "ping" => diag_ping(&args),
        "traceroute" => diag_traceroute(&args, true),
        "tracepath" => diag_traceroute(&args, false),
        "ip" => diag_ip(&args),
        "bridge" => diag_bridge(&args),
        "ovs-vsctl" => match args.as_slice() {
            ["show"] | ["list-br"] => Ok(()),
            ["list-ports", br] if word(br) => Ok(()),
            _ => Err("ovs-vsctl får bara köras som `show`, `list-br` eller `list-ports BRYGGA`.".into()),
        },
        "ovs-appctl" => match args.as_slice() {
            ["fdb/show", br] if word(br) => Ok(()),
            _ => Err("ovs-appctl får bara köras som `fdb/show BRYGGA`.".into()),
        },
        "nft" => diag_nft(&args),
        "tcpdump" => diag_tcpdump(&args),
        "cat" => match args.as_slice() {
            [p] if p.starts_with("/proc/sys/net/") && !p.contains("..") => Ok(()),
            _ => Err("cat får bara läsa filer under /proc/sys/net/.".into()),
        },
        "sysctl" => diag_sysctl(&args),
        other => Err(format!(
            "Kommandot \"{other}\" är inte tillåtet. Tillåtet: ping, traceroute, tracepath, ip (visa), bridge (visa), ovs-vsctl show/list-br/list-ports, ovs-appctl fdb/show, nft list, tcpdump -c, cat /proc/sys/net/..., sysctl net....",
        )),
    };
    ok.map(|_| argv)
}

fn safe_word(a: &str) -> bool {
    !a.is_empty()
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-' | '+' | '='))
}

/// Ett namn eller en adress utan inledande bindestreck.
fn word(a: &str) -> bool {
    !a.is_empty() && !a.starts_with('-') && !a.contains('=') && safe_word(a)
}

fn num_in(a: &str, lo: u32, hi: u32, what: &str) -> Result<u32, String> {
    match a.parse::<u32>() {
        Ok(n) if (lo..=hi).contains(&n) => Ok(n),
        _ => Err(format!(
            "{what} måste vara ett tal mellan {lo} och {hi} (fick \"{a}\")."
        )),
    }
}

fn diag_ping(args: &[&str]) -> Result<(), String> {
    let mut count = false;
    let mut target = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-c" => {
                num_in(
                    args.get(i + 1).copied().unwrap_or(""),
                    1,
                    10,
                    "Antalet efter -c (högst 10)",
                )?;
                count = true;
                i += 1;
            }
            "-W" | "-w" => {
                num_in(args.get(i + 1).copied().unwrap_or(""), 1, 30, "Tiden efter -W/-w")?;
                i += 1;
            }
            "-s" => {
                num_in(
                    args.get(i + 1).copied().unwrap_or(""),
                    0,
                    65507,
                    "Storleken efter -s",
                )?;
                i += 1;
            }
            "-t" => {
                num_in(args.get(i + 1).copied().unwrap_or(""), 1, 255, "TTL efter -t")?;
                i += 1;
            }
            "-M" => {
                let v = args.get(i + 1).copied().unwrap_or("");
                if !matches!(v, "do" | "dont" | "want") {
                    return Err("-M tar do, dont eller want.".into());
                }
                i += 1;
            }
            "-I" => {
                let v = args.get(i + 1).copied().unwrap_or("");
                if !word(v) {
                    return Err("-I tar ett gränssnittsnamn eller en adress.".into());
                }
                i += 1;
            }
            "-n" | "-q" | "-4" | "-6" | "-D" => {}
            a if a.starts_with('-') => {
                return Err(format!(
                    "Flaggan {a} är inte tillåten för ping (skriv t.ex. -c 3, med blanksteg)."
                ));
            }
            a if word(a) => target += 1,
            a => return Err(format!("\"{a}\" är ingen giltig adress eller värd.")),
        }
        i += 1;
    }
    if !count {
        return Err(
            "ping måste ha -c (högst 10), annars tar den aldrig slut. Exempel: ping -c 3 10.0.0.1".into(),
        );
    }
    if target != 1 {
        return Err("ping tar exakt en adress eller värd.".into());
    }
    Ok(())
}

fn diag_traceroute(args: &[&str], full: bool) -> Result<(), String> {
    let mut target = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-n" => {}
            "-4" | "-6" | "-I" if full => {}
            "-m" => {
                num_in(
                    args.get(i + 1).copied().unwrap_or(""),
                    1,
                    30,
                    "Antalet hopp efter -m",
                )?;
                i += 1;
            }
            "-w" | "-q" if full => {
                num_in(
                    args.get(i + 1).copied().unwrap_or(""),
                    1,
                    10,
                    "Värdet efter -w/-q",
                )?;
                i += 1;
            }
            a if a.starts_with('-') => return Err(format!("Flaggan {a} är inte tillåten här.")),
            a if word(a) => target += 1,
            a => return Err(format!("\"{a}\" är ingen giltig adress eller värd.")),
        }
        i += 1;
    }
    if target != 1 {
        return Err("Ange exakt en adress eller värd.".into());
    }
    Ok(())
}

fn diag_ip(args: &[&str]) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        if !matches!(
            args[i],
            "-br" | "-brief" | "-s" | "-d" | "-j" | "-4" | "-6" | "-o" | "-p"
        ) {
            return Err(format!(
                "ip-flaggan {} är inte tillåten (tillåtna: -br -s -d -j -4 -6 -o -p).",
                args[i]
            ));
        }
        i += 1;
    }
    let Some(obj) = args.get(i) else {
        return Err("ip behöver ett objekt: addr, link, route eller neigh.".into());
    };
    if !matches!(
        *obj,
        "addr" | "address" | "link" | "route" | "neigh" | "neighbor" | "neighbour"
    ) {
        return Err(format!(
            "ip {obj} är inte tillåtet; bara addr, link, route och neigh (visa)."
        ));
    }
    i += 1;
    if matches!(args.get(i), Some(&"show") | Some(&"list") | Some(&"ls")) {
        i += 1;
    }
    let mut want_value = false;
    for a in &args[i..] {
        if want_value {
            if !word(a) {
                return Err(format!("\"{a}\" är inget giltigt värde."));
            }
            want_value = false;
        } else if matches!(
            *a,
            "dev" | "master" | "type" | "table" | "scope" | "vrf" | "to" | "proto" | "via"
        ) {
            want_value = true;
        } else if *a == "up"
            || *a == "default"
            || (word(a)
                && a.chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
                && a.chars()
                    .any(|c| c.is_ascii_digit() || matches!(c, '.' | ':' | '/')))
        {
        } else {
            return Err(format!(
                "\"{a}\" är inte tillåtet i ip (bara visa: show, dev X, up ...)."
            ));
        }
    }
    if want_value {
        return Err("Ett värde saknas i slutet av ip-kommandot.".into());
    }
    Ok(())
}

fn diag_bridge(args: &[&str]) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        if !matches!(args[i], "-s" | "-d" | "-j" | "-p") {
            return Err(format!(
                "bridge-flaggan {} är inte tillåten (tillåtna: -s -d -j -p).",
                args[i]
            ));
        }
        i += 1;
    }
    match args.get(i) {
        Some(&"fdb") | Some(&"link") | Some(&"vlan") => i += 1,
        _ => return Err("bridge får bara visa fdb, link eller vlan (`bridge fdb show`).".into()),
    }
    if args.get(i) == Some(&"show") {
        i += 1;
    }
    let mut want_value = false;
    for a in &args[i..] {
        if want_value {
            if !word(a) {
                return Err(format!("\"{a}\" är inget giltigt värde."));
            }
            want_value = false;
        } else if matches!(*a, "dev" | "br") {
            want_value = true;
        } else {
            return Err(format!(
                "\"{a}\" är inte tillåtet i bridge (bara show, dev X, br X)."
            ));
        }
    }
    if want_value {
        return Err("Ett värde saknas i slutet av bridge-kommandot.".into());
    }
    Ok(())
}

fn diag_nft(args: &[&str]) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        if !matches!(args[i], "-a" | "-n" | "-s" | "-j") {
            return Err(format!(
                "nft-flaggan {} är inte tillåten (tillåtna: -a -n -s -j).",
                args[i]
            ));
        }
        i += 1;
    }
    if args.get(i) != Some(&"list") {
        return Err("nft får bara köras som `nft list ...` (t.ex. `nft list ruleset`).".into());
    }
    let sub = args.get(i + 1).copied().unwrap_or("");
    if !matches!(
        sub,
        "ruleset"
            | "tables"
            | "table"
            | "chain"
            | "chains"
            | "set"
            | "sets"
            | "map"
            | "maps"
            | "counter"
            | "counters"
            | "quota"
            | "quotas"
            | "flowtables"
            | "hooks"
    ) {
        return Err("nft list tar ruleset, tables, table, chain, set, counters ...".into());
    }
    if args[i + 2..].iter().any(|a| !word(a)) {
        return Err("nft list: ogiltigt namn.".into());
    }
    Ok(())
}

fn diag_tcpdump(args: &[&str]) -> Result<(), String> {
    let mut count = false;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-c" => {
                num_in(
                    args.get(i + 1).copied().unwrap_or(""),
                    1,
                    50,
                    "Antalet efter -c (högst 50)",
                )?;
                count = true;
                i += 1;
            }
            "-i" => {
                if !word(args.get(i + 1).copied().unwrap_or("")) {
                    return Err("-i tar ett gränssnittsnamn.".into());
                }
                i += 1;
            }
            "-s" => {
                num_in(
                    args.get(i + 1).copied().unwrap_or(""),
                    0,
                    65535,
                    "Storleken efter -s",
                )?;
                i += 1;
            }
            "-n" | "-nn" | "-e" | "-q" | "-v" | "-vv" | "-l" | "-t" | "-tt" | "-X" | "-XX" => {}
            a if a.starts_with('-') => {
                return Err(format!(
                    "tcpdump-flaggan {a} är inte tillåten (t.ex. -w skriver filer)."
                ));
            }
            a if word(a) => {}
            a => return Err(format!("\"{a}\" är inget giltigt filter.")),
        }
        i += 1;
    }
    if !count {
        return Err(
            "tcpdump måste ha -c (högst 50) så att den tar slut. Exempel: tcpdump -n -c 5 -i eth0 icmp"
                .into(),
        );
    }
    Ok(())
}

fn diag_sysctl(args: &[&str]) -> Result<(), String> {
    let mut names = 0;
    for a in args {
        if *a == "-n" {
            continue;
        }
        if a.starts_with('-') || a.contains('=') {
            return Err("sysctl får bara läsa (inte -w och inte NAMN=värde).".into());
        }
        if !a.starts_with("net.") || !word(a) {
            return Err(
                "sysctl får bara läsa nycklar som börjar med net. (t.ex. net.ipv4.ip_forward).".into(),
            );
        }
        names += 1;
    }
    if names == 0 {
        return Err("sysctl behöver en nyckel, t.ex. net.ipv4.ip_forward.".into());
    }
    Ok(())
}

/// Programmets sida: lyssnar på socketen i en egen tråd.
#[derive(Debug)]
pub struct ControlServer {
    rx: Mutex<Receiver<Pending>>,
    clients: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    path: PathBuf,
}

/// En förfrågan som väntar på svar från programmet.
pub struct Pending {
    pub request: Request,
    tx: Sender<Response>,
}

impl Pending {
    /// Skickar svaret till klienten. Kan anropas senare (t.ex. när ett bygge är klart).
    pub fn reply(self, r: Response) {
        let _ = self.tx.send(r);
    }
}

impl ControlServer {
    /// Skapar socketen (rättigheter 0600, katalogen 0700) och börjar lyssna.
    /// Fel om ett annat Nätlabb redan lyssnar.
    pub fn start() -> anyhow::Result<ControlServer> {
        use anyhow::Context;
        let path = socket_path();
        if let Some(dir) = path.parent() {
            let own_dir = std::env::var_os(SOCKET_ENV).is_none_or(|p| p.is_empty());
            if own_dir {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            } else {
                std::fs::create_dir_all(dir)?;
            }
        }
        if path.exists() {
            if UnixStream::connect(&path).is_ok() {
                anyhow::bail!("Ett annat Nätlabb lyssnar redan på {}.", path.display());
            }
            let _ = std::fs::remove_file(&path);
        }
        let listener =
            UnixListener::bind(&path).with_context(|| format!("kunde inte lyssna på {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let (tx, rx) = mpsc::channel::<Pending>();
        let clients = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (c2, s2) = (clients.clone(), stop.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if s2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = conn else { continue };
                let (tx, c) = (tx.clone(), c2.clone());
                std::thread::spawn(move || {
                    c.fetch_add(1, Ordering::SeqCst);
                    serve_client(stream, tx);
                    c.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(ControlServer {
            rx: Mutex::new(rx),
            clients,
            stop,
            path,
        })
    }

    /// Förfrågningar sedan förra anropet. Blockerar inte.
    pub fn poll(&self) -> Vec<Pending> {
        let rx = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        rx.try_iter().collect()
    }

    /// Antal anslutna klienter (för att visa att en AI är ansluten).
    pub fn clients(&self) -> usize {
        self.clients.load(Ordering::SeqCst)
    }
}

fn serve_client(stream: UnixStream, tx: Sender<Pending>) {
    let Ok(mut out) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(&line) {
            Err(e) => Response {
                ok: false,
                message: format!("Ogiltig förfrågan: {e}"),
                data: serde_json::Value::Null,
            },
            Ok(request) => {
                let (rtx, rrx) = mpsc::channel();
                if tx.send(Pending { request, tx: rtx }).is_err() {
                    Response {
                        ok: false,
                        message: "Nätlabb håller på att stängas.".into(),
                        ..Default::default()
                    }
                } else {
                    rrx.recv().unwrap_or_else(|_| Response {
                        ok: false,
                        message: "Programmet svarade inte på förfrågan.".into(),
                        ..Default::default()
                    })
                }
            }
        };
        let Ok(mut s) = serde_json::to_string(&resp) else {
            return;
        };
        s.push('\n');
        if out.write_all(s.as_bytes()).and_then(|_| out.flush()).is_err() {
            return;
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Väck accept-tråden så att den ser stoppflaggan.
        let _ = UnixStream::connect(&self.path);
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Klientens sida: skickar en förfrågan till det öppna programmet och väntar
/// på svaret (högst `timeout`). Felet är `NotRunning` om ingen lyssnar.
pub fn call(req: &Request, timeout: Duration) -> anyhow::Result<Response> {
    let path = socket_path();
    let stream = UnixStream::connect(&path).map_err(|_| NotRunning(path.clone()))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut out = stream.try_clone()?;
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    out.write_all(line.as_bytes())?;
    out.flush()?;
    let mut reply = String::new();
    match BufReader::new(stream).read_line(&mut reply) {
        Ok(0) => anyhow::bail!("Nätlabb stängde anslutningen utan svar."),
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            anyhow::bail!("Nätlabb svarade inte inom {} sekunder.", timeout.as_secs())
        }
        Err(e) => return Err(e.into()),
    }
    Ok(serde_json::from_str(&reply)?)
}

/// Testerna sätter en processglobal miljövariabel, så de tar den här låsningen.
#[cfg(test)]
pub(crate) fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static ENV: Mutex<()> = Mutex::new(());
    ENV.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Iface, NodeKind};
    use serde_json::json;

    fn ed(v: serde_json::Value) -> Edit {
        serde_json::from_value(v).unwrap()
    }

    fn apply(t: &mut Topology, v: serde_json::Value) -> anyhow::Result<String> {
        apply_edit(t, &ed(v))
    }

    fn node<'a>(t: &'a Topology, name: &str) -> &'a crate::model::Node {
        t.nodes.iter().find(|n| n.name == name).unwrap()
    }

    #[test]
    fn add_remove_rename() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "pc", "name": "pc1"})).unwrap();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "OvsSwitch", "name": "sw0", "pos": [10.0, 20.0]}),
        )
        .unwrap();
        apply(&mut t, json!({"op": "add_device", "kind": "ovs_switch"})).unwrap();
        assert_eq!(t.nodes.len(), 3);
        assert_eq!(node(&t, "sw0").pos, [10.0, 20.0]);
        assert_eq!(t.nodes[2].name, "sw1");
        // Dubbletter, dåliga namn och okända typer.
        assert!(apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "pc1"})).is_err());
        assert!(apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "a b"})).is_err());
        assert!(
            apply(
                &mut t,
                json!({"op": "add_device", "kind": "Switch", "name": "ett-väldigt-långt-namn"})
            )
            .is_err()
        );
        assert!(serde_json::from_value::<Edit>(json!({"op": "add_device", "kind": "toaster"})).is_err());
        apply(
            &mut t,
            json!({"op": "rename_device", "name": "pc1", "new_name": "fil"}),
        )
        .unwrap();
        assert!(
            apply(
                &mut t,
                json!({"op": "rename_device", "name": "fil", "new_name": "sw0"})
            )
            .is_err()
        );
        let e = apply(&mut t, json!({"op": "remove_device", "name": "pc9"}))
            .unwrap_err()
            .to_string();
        assert!(e.contains("fil") && e.contains("sw0"), "{e}");
        apply(&mut t, json!({"op": "remove_device", "name": "fil"})).unwrap();
        assert_eq!(t.nodes.len(), 2);
    }

    #[test]
    fn auto_positions_do_not_overlap() {
        let mut t = Topology::default();
        for _ in 0..30 {
            apply(&mut t, json!({"op": "add_device", "kind": "Pc"})).unwrap();
        }
        for (i, a) in t.nodes.iter().enumerate() {
            for b in &t.nodes[i + 1..] {
                assert!(
                    (a.pos[0] - b.pos[0]).abs() >= 140.0 || (a.pos[1] - b.pos[1]).abs() >= 110.0,
                    "{} och {} överlappar",
                    a.name,
                    b.name
                );
            }
        }
    }

    #[test]
    fn connect_disconnect() {
        let mut t = Topology::default();
        for (k, n) in [
            ("Switch", "sw"),
            ("Pc", "pc1"),
            ("Pc", "pc2"),
            ("Vm", "vm1"),
            ("External", "eth9"),
        ] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "sw", "b": "pc1"})).unwrap();
        apply(
            &mut t,
            json!({"op": "connect", "a": "pc2", "b": "sw", "a_iface": "lan0", "b_iface": "port2"}),
        )
        .unwrap();
        let l = &t.links[1];
        assert_eq!(
            (l.a.iface.name.as_str(), l.b.iface.name.as_str()),
            ("lan0", "port2")
        );
        assert!(apply(&mut t, json!({"op": "connect", "a": "sw", "b": "sw"})).is_err());
        assert!(
            apply(
                &mut t,
                json!({"op": "connect", "a": "sw", "b": "pc1", "b_iface": "eth0"})
            )
            .is_err(),
            "eth0 används redan"
        );
        assert!(
            apply(
                &mut t,
                json!({"op": "connect", "a": "sw", "b": "pc1", "b_iface": "ett-alldeles-for-langt"})
            )
            .is_err()
        );
        apply(&mut t, json!({"op": "connect", "a": "sw", "b": "vm1"})).unwrap();
        assert!(
            apply(&mut t, json!({"op": "connect", "a": "pc1", "b": "vm1"})).is_err(),
            "VM har bara ett gränssnitt"
        );
        assert!(apply(&mut t, json!({"op": "connect", "a": "vm1", "b": "eth9"})).is_err());
        apply(&mut t, json!({"op": "connect", "a": "eth9", "b": "sw"})).unwrap();
        assert!(
            apply(&mut t, json!({"op": "connect", "a": "nope", "b": "sw"}))
                .unwrap_err()
                .to_string()
                .contains("pc1")
        );
        apply(&mut t, json!({"op": "disconnect", "a": "pc1", "b": "sw"})).unwrap();
        assert!(apply(&mut t, json!({"op": "disconnect", "a": "pc1", "b": "sw"})).is_err());
        assert_eq!(t.links.len(), 3);
    }

    #[test]
    fn set_interface_and_peer_ends() {
        let mut t = Topology::default();
        for (k, n) in [("OvsSwitch", "sw"), ("Pc", "pc1"), ("Vm", "vm1")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "sw", "b": "pc1"})).unwrap();
        apply(&mut t, json!({"op": "connect", "a": "sw", "b": "vm1"})).unwrap();
        apply(&mut t, json!({"op": "set_interface", "device": "pc1", "iface": "eth0", "addrs": ["10.0.0.5/24"], "mtu": 1450, "up": false})).unwrap();
        let i: &Iface = &t.links[0].b.iface;
        assert_eq!(
            (i.addrs.clone(), i.mtu, i.up),
            (vec!["10.0.0.5/24".to_string()], Some(1450), false)
        );
        // VLAN på pc1:s gränssnitt hamnar på switchens port (andra änden gäller inte: fel).
        assert!(
            apply(
                &mut t,
                json!({"op": "set_interface", "device": "pc1", "iface": "eth0", "vlan": {"Access": 10}})
            )
            .is_err()
        );
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "sw", "iface": "v-pc1", "vlan": {"Access": 10}}),
        )
        .unwrap();
        assert_eq!(t.links[0].a.iface.vlan, VlanMode::Access(10));
        assert!(
            apply(
                &mut t,
                json!({"op": "set_interface", "device": "sw", "iface": "v-pc1", "vlan": {"Access": 5000}})
            )
            .is_err()
        );
        assert!(
            apply(
                &mut t,
                json!({"op": "set_interface", "device": "sw", "iface": "v-pc1", "addrs": ["1.2.3.4/24"]})
            )
            .is_err()
        );
        // VM: inställningarna hamnar på switchens ände av kabeln.
        let vm_if = t.links[1].b.iface.name.clone();
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "vm1", "iface": vm_if, "vlan": {"Trunk": [10, 20]}}),
        )
        .unwrap();
        assert_eq!(t.links[1].a.iface.vlan, VlanMode::Trunk(vec![10, 20]));
        assert_eq!(t.links[1].b.iface.vlan, VlanMode::None);
        let e = apply(
            &mut t,
            json!({"op": "set_interface", "device": "pc1", "iface": "eth7"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("eth0"), "{e}");
        assert!(
            apply(
                &mut t,
                json!({"op": "set_interface", "device": "pc1", "iface": "eth0", "addrs": ["10.0.0.5"]})
            )
            .is_err()
        );
    }

    #[test]
    fn set_device() {
        let mut t = Topology::default();
        for (k, n) in [("Router", "r"), ("Vm", "vm1"), ("Switch", "sw")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "set_device", "name": "r", "gateway": "10.0.0.1", "forwarding": false, "nft": "table inet x {}"})).unwrap();
        let r = node(&t, "r");
        assert_eq!(
            (r.ns.gateway.as_str(), r.ns.forwarding, r.ns.nft.as_str()),
            ("10.0.0.1", false, "table inet x {}")
        );
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "r", "gateway": "inte-en-ip"})
            )
            .is_err()
        );
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "sw", "gateway": "10.0.0.1"})
            )
            .is_err()
        );
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "r", "vm_gateway": "10.0.0.1"})
            )
            .is_err()
        );
        let img = crate::vm::catalog().first().map(|i| i.id);
        if let Some(img) = img {
            apply(&mut t, json!({"op": "set_device", "name": "vm1", "vm_image": img, "vm_addrs": ["10.0.0.9/24"], "vm_gateway": "10.0.0.1"})).unwrap();
            let vm = node(&t, "vm1");
            assert_eq!(
                (vm.vm.image.as_str(), vm.vm.addrs.len(), vm.vm.gateway.as_str()),
                (img, 1, "10.0.0.1")
            );
        }
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "vm1", "vm_image": "finns-inte"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Okänd avbild"), "{e}");
    }

    #[test]
    fn auto_address_template_clear() {
        let mut t = Topology::default();
        let e = apply(&mut t, json!({"op": "load_template", "id": "nej"}))
            .unwrap_err()
            .to_string();
        assert!(e.contains("01a"), "{e}");
        apply(&mut t, json!({"op": "load_template", "id": "01a"})).unwrap();
        assert!(!t.nodes.is_empty());
        apply(&mut t, json!({"op": "auto_address"})).unwrap();
        apply(&mut t, json!({"op": "clear"})).unwrap();
        assert!(t.nodes.is_empty() && t.links.is_empty());
        assert_eq!(NodeKind::ALL.len(), 8);
    }

    #[test]
    fn diagnose_whitelist() {
        let ok = [
            "ping -c 3 10.0.0.1",
            "ping -c 10 -W 2 host.example",
            "traceroute -n 10.0.0.1",
            "tracepath 10.0.0.1",
            "ip -br addr",
            "ip addr show dev eth0",
            "ip -s link",
            "ip -d link show",
            "ip route",
            "ip route show table main",
            "ip neigh show",
            "ip -j route",
            "bridge fdb show",
            "bridge link",
            "bridge vlan show",
            "ovs-vsctl show",
            "ovs-vsctl list-br",
            "ovs-vsctl list-ports sw0",
            "ovs-appctl fdb/show sw0",
            "nft list ruleset",
            "nft list table inet nordvik",
            "tcpdump -n -c 5 -i eth0 icmp",
            "tcpdump -c 50 port 80",
            "cat /proc/sys/net/ipv4/ip_forward",
            "sysctl net.ipv4.ip_forward",
            "sysctl -n net.ipv4.ip_forward",
        ];
        for c in ok {
            let argv = diag_allowed(c).unwrap_or_else(|e| panic!("{c}: {e}"));
            assert_eq!(argv, shell_words::split(c).unwrap());
        }
        let bad = [
            "",
            "rm -rf /",
            "ping 10.0.0.1",
            "ping -c 11 10.0.0.1",
            "ping -c 3 -f 10.0.0.1",
            "ping -c 3 10.0.0.1; reboot",
            "ping -c 3 10.0.0.1 && ls",
            "ping -c 3 $(id)",
            "ping -c3 10.0.0.1",
            "ip addr add 10.0.0.1/24 dev eth0",
            "ip link set eth0 down",
            "ip netns exec x sh",
            "ip route del default",
            "ip -n x addr",
            "bridge fdb add 00:11 dev x",
            "ovs-vsctl add-br x",
            "ovs-vsctl del-br x",
            "ovs-appctl exit",
            "nft flush ruleset",
            "nft -f /etc/x list ruleset",
            "nft add table x",
            "tcpdump -i eth0",
            "tcpdump -c 51",
            "tcpdump -c 5 -w /tmp/x",
            "cat /etc/shadow",
            "cat /proc/sys/net/../../etc/shadow",
            "sysctl -w net.ipv4.ip_forward=1",
            "sysctl net.ipv4.ip_forward=1",
            "sysctl kernel.hostname",
            "bash -c ls",
            "ping -c 3 'a b'",
            "ping -c 3 \"unterminated",
        ];
        for c in bad {
            let e = diag_allowed(c).expect_err(c);
            assert!(!e.is_empty(), "{c}");
        }
    }

    #[test]
    fn azure_edits() {
        let mut t = Topology::default();
        for (k, n) in [("azure", "az1"), ("Pc", "pc1")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        assert_eq!(node(&t, "az1").kind, NodeKind::Azure);
        apply(
            &mut t,
            json!({"op": "set_device", "name": "az1",
                "azure_vm": {"resource_group": "rg", "vm_name": "web1", "subscription": "sub-1"},
                "azure_addrs": ["192.168.1.50/24"], "azure_routes": ["192.168.2.0/24 via 192.168.1.1"], "azure_port": 51821}),
        )
        .unwrap();
        let a = node(&t, "az1").azure.clone();
        assert_eq!(
            (
                a.resource_group.as_str(),
                a.vm_name.as_str(),
                a.subscription.as_str()
            ),
            ("rg", "web1", "sub-1")
        );
        assert_eq!(
            (a.addrs, a.routes, a.port),
            (
                vec!["192.168.1.50/24".to_string()],
                vec!["192.168.2.0/24 via 192.168.1.1".to_string()],
                51821
            )
        );

        // Samma VM igen behåller anslutningen, en annan glömmer den.
        {
            let n = t.node_mut(1).unwrap();
            n.azure.remote_pubkey = "KEY".into();
            n.azure.public_ip = "1.2.3.4".into();
        }
        apply(&mut t, json!({"op": "set_device", "name": "az1", "azure_vm": {"resource_group": "rg", "vm_name": "web1", "subscription": "sub-1"}})).unwrap();
        assert_eq!(node(&t, "az1").azure.remote_pubkey, "KEY");
        apply(&mut t, json!({"op": "set_device", "name": "az1", "azure_vm": {"resource_group": "rg", "vm_name": "web2"}})).unwrap();
        let a = &node(&t, "az1").azure;
        assert!(
            a.remote_pubkey.is_empty()
                && a.public_ip.is_empty()
                && a.subscription.is_empty()
                && a.vm_name == "web2"
        );

        // Fel.
        for bad in [
            json!({"azure_addrs": ["192.168.1.50"]}),
            json!({"azure_routes": ["default via 10.0.0.1"]}),
            json!({"azure_routes": ["0.0.0.0/0 via 10.0.0.1"]}),
            json!({"azure_routes": ["10.0.0.0/8 via x"]}),
            json!({"azure_port": 80}),
            json!({"azure_vm": {"resource_group": "", "vm_name": "x"}}),
        ] {
            let mut v = json!({"op": "set_device", "name": "az1"});
            v.as_object_mut()
                .unwrap()
                .extend(bad.as_object().unwrap().clone());
            assert!(apply(&mut t, v.clone()).is_err(), "{v}");
        }
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "pc1", "azure_addrs": ["10.0.0.1/24"]})
            )
            .is_err()
        );
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "az1", "gateway": "10.0.0.1"})
            )
            .is_err()
        );
        // En Azure-VM har bara en kabel.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        apply(&mut t, json!({"op": "connect", "a": "sw", "b": "az1"})).unwrap();
        assert!(apply(&mut t, json!({"op": "connect", "a": "pc1", "b": "az1"})).is_err());
    }

    #[test]
    fn azure_requests_wire_format() {
        for (req, want) in [
            (Request::AzureStatus, json!({"req": "azure_status"})),
            (
                Request::AzureListVms { subscription: None },
                json!({"req": "azure_list_vms", "subscription": null}),
            ),
            (
                Request::AzureConnect { device: "a".into() },
                json!({"req": "azure_connect", "device": "a"}),
            ),
            (
                Request::AzureDisconnect { device: "a".into() },
                json!({"req": "azure_disconnect", "device": "a"}),
            ),
            (
                Request::AzureStartVm { device: "a".into() },
                json!({"req": "azure_start_vm", "device": "a"}),
            ),
            (
                Request::AzureStopVm { device: "a".into() },
                json!({"req": "azure_stop_vm", "device": "a"}),
            ),
        ] {
            assert_eq!(serde_json::to_value(&req).unwrap(), want);
            assert_eq!(serde_json::from_value::<Request>(want).unwrap(), req);
        }
        // `subscription` får saknas.
        assert_eq!(
            serde_json::from_value::<Request>(json!({"req": "azure_list_vms"})).unwrap(),
            Request::AzureListVms { subscription: None }
        );
    }

    fn temp_socket(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("natlabb-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("sub").join("c.sock")
    }

    #[test]
    fn socket_path_env() {
        let _g = test_env_lock();
        unsafe { std::env::set_var(SOCKET_ENV, "/tmp/x/y.sock") };
        assert_eq!(socket_path(), PathBuf::from("/tmp/x/y.sock"));
        unsafe { std::env::remove_var(SOCKET_ENV) };
        assert!(socket_path().ends_with("control.sock"));
    }

    #[test]
    fn server_client_roundtrip() {
        let _g = test_env_lock();
        let path = temp_socket("rt");
        unsafe { std::env::set_var(SOCKET_ENV, &path) };

        // Ingen lyssnar än.
        let e = call(&Request::Check, Duration::from_secs(1)).unwrap_err();
        assert!(e.downcast_ref::<NotRunning>().is_some());

        // En kvarglömd socketfil (ingen lyssnar) tas bort.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());

        let server = ControlServer::start().unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // En andra instans nekas.
        assert!(ControlServer::start().unwrap_err().to_string().contains("redan"));

        // "GUI-tråden": svarar på förfrågningarna.
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let handle = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                for p in server.poll() {
                    let r = match &p.request {
                        Request::Diagnose { device, command } => Response {
                            ok: true,
                            message: format!("{device}: {command}"),
                            data: json!({"n": 1}),
                        },
                        Request::Check => Response {
                            ok: false,
                            message: "fel".into(),
                            ..Default::default()
                        },
                        _ => Response {
                            ok: true,
                            message: "ok".into(),
                            ..Default::default()
                        },
                    };
                    p.reply(r);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            server
        });

        let r = call(
            &Request::Diagnose {
                device: "pc1".into(),
                command: "ip -br addr".into(),
            },
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            (r.ok, r.message.as_str(), r.data["n"].as_i64()),
            (true, "pc1: ip -br addr", Some(1))
        );
        let r = call(&Request::Check, Duration::from_secs(5)).unwrap();
        assert!(!r.ok);
        let r = call(
            &Request::Edit {
                edits: vec![Edit::Clear],
            },
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(r.ok);

        // Ogiltig rad ger ett felsvar, inte ett avbrott.
        let mut s = UnixStream::connect(&path).unwrap();
        s.write_all(b"{\"req\":\"nope\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(s.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let r: Response = serde_json::from_str(&line).unwrap();
        assert!(!r.ok && r.message.contains("Ogiltig"));
        std::thread::sleep(Duration::from_millis(50));
        assert!(handle.thread().id() != std::thread::current().id());

        stop.store(true, Ordering::SeqCst);
        let server = handle.join().unwrap();
        assert!(server.clients() >= 1);
        drop(s);
        drop(server);
        assert!(!path.exists(), "socketen ska tas bort");
        unsafe { std::env::remove_var(SOCKET_ENV) };
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }
}
