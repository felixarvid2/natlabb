//! Styrning av det öppna programmet utifrån, för AI-assistenter via MCP
//! (`natlabb mcp`). Det grafiska programmet lyssnar på en Unix-socket som bara
//! användaren kan öppna; varje rad är en JSON-förfrågan och varje svar en rad.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::assistant::{endpoint, mask};
use crate::bond::{self, BondMode};
use crate::model::{
    Account, Appliance, Auto6, Backend, BalanceAlgorithm, DnsRecord, Dot1x, EapLogin, Engine, IdsMode,
    IdsRule, IpsecAuth, IpsecCert, LdapGroup, LinkId, MAX_IFNAME, MacAccount, NodeId, NodeKind,
    PortSecurityAction, RaServer, Service, ServiceEngine, ServiceKind, Share, Topology, VlanMode, VpnMode,
    Zone, mac_normalized,
};
use crate::model::{Mirror, Snooping};
use crate::netem;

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

/// Värdet för `pim` i `set_device`: `false` stänger av, annars inställningarna.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum PimSet {
    Off(bool),
    Config(crate::pim::Pim),
}

/// Värdet för `nat64` i `set_device`: `false` stänger av, annars inställningarna.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum Nat64Set {
    Off(bool),
    Config(crate::nat64::Nat64),
}

/// Värdet för `multicast` i `set_device` på en switch.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum McastSet {
    Off(bool),
    Config(crate::mcast::McastSwitch),
}

/// Värdet för `isis` i `set_device`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum IsisSet {
    On(bool),
    Config(Box<crate::isis::Isis>),
}

/// Ett kontor i [`Edit::SetSdwan`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SdwanMemberSpec {
    pub device: String,
    pub underlays: Vec<crate::sdwan::Underlay>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
}

/// SD-WAN-nätet i [`Edit::SetSdwan`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SdwanSpec {
    pub members: Vec<SdwanMemberSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<String>,
    /// Tom lista: standardklasserna.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<crate::sdwan::Class>,
}

fn set_sdwan(t: &mut Topology, spec: Option<&SdwanSpec>) -> anyhow::Result<String> {
    use anyhow::bail;

    let Some(spec) = spec else {
        t.sdwan = None;
        return Ok("Tog bort SD-WAN.".into());
    };
    let mut members = Vec::new();
    for m in &spec.members {
        let id = find_node(t, &m.device)?;
        if !t.node(id).is_some_and(crate::sdwan::capable) {
            bail!("SD-WAN gäller en router, inte {}.", m.device);
        }
        members.push(crate::sdwan::Member {
            node: id,
            underlays: m.underlays.clone(),
            prefixes: m.prefixes.clone(),
        });
    }
    let hub = spec.hub.as_deref().map(|h| find_node(t, h)).transpose()?;
    if hub.is_some_and(|h| !members.iter().any(|m| m.node == h)) {
        bail!("Navet måste vara med i SD-WAN.");
    }
    for m in &members {
        if let Some(n) = t.node_mut(m.node) {
            n.ns.forwarding = true;
        }
    }
    let n = members.len();
    t.sdwan = Some(Box::new(crate::sdwan::Sdwan {
        members,
        hub,
        classes: spec.classes.clone(),
    }));
    Ok(format!("SD-WAN med {n} kontor."))
}

fn set_test(
    t: &mut Topology,
    id: Option<u32>,
    name: Option<&str>,
    check: Option<&crate::uppdrag::Check>,
    enabled: Option<bool>,
) -> anyhow::Result<String> {
    use anyhow::{Context, anyhow};
    let Some(id) = id else {
        let check = check.context("Ett nytt test behöver check, det som ska gälla.")?;
        let new = crate::labbtest::add(t, name.unwrap_or(""), check.clone()).map_err(anyhow::Error::msg)?;
        let text = check.text();
        if let Some(x) = t.tests.iter_mut().find(|x| x.id == new) {
            x.enabled = enabled.unwrap_or(true);
        }
        return Ok(format!("La till test {new}: {text}"));
    };
    let x = t
        .tests
        .iter_mut()
        .find(|x| x.id == id)
        .ok_or_else(|| anyhow!("Det finns inget test med numret {id}."))?;
    let mut new = x.clone();
    if let Some(n) = name {
        new.name = n.trim().to_string();
    }
    if let Some(c) = check {
        new.check = c.clone();
    }
    new.enabled = enabled.unwrap_or(new.enabled);
    crate::labbtest::valid(&new).map_err(anyhow::Error::msg)?;
    *x = new;
    Ok(format!("Ändrade test {id}."))
}

/// En ändring av ritningen. Enheter anges med namn, så att en AI kan använda dem.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
// `SetDevice` har många valfria fält; en `Edit` är kortlivad, så storleken spelar ingen roll.
#[allow(clippy::large_enum_variant)]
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
    /// Lägg till ett labbtest, eller ändra det med `id`. Ett test påverkar aldrig bygget.
    SetTest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u32>,
        /// Eget namn. Tom text: målets text visas.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Vad som ska gälla. Krävs för ett nytt test.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        check: Option<crate::uppdrag::Check>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
    },
    /// Ta bort ett labbtest.
    RemoveTest {
        id: u32,
    },
    /// Flytta en enhet till en av datorerna i listan (`None` eller tom text:
    /// den här datorn). Datorer och deras ssh-mål läggs bara till av användaren.
    AssignMachine {
        name: String,
        #[serde(default)]
        machine: Option<String>,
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
    /// Kabelegenskaper (netem) på kabeln/kablarna mellan två enheter, samma
    /// åt båda hållen. Fält som saknas lämnas; 0 tar bort värdet.
    SetCable {
        a: String,
        b: String,
        /// Bara kabeln med det här gränssnittet på `a`.
        a_iface: Option<String>,
        delay_ms: Option<u32>,
        jitter_ms: Option<u32>,
        /// Procent, högst två decimaler.
        loss_percent: Option<f64>,
        rate_kbit: Option<u32>,
    },
    /// MACsec på kabeln vid gränssnittet `iface` på `device` (fält som är
    /// `None` lämnas). En angiven inställning slår på MACsec.
    SetMacsec {
        device: String,
        iface: String,
        #[serde(default)]
        enabled: Option<bool>,
        /// Nyckelns namn, hex.
        #[serde(default)]
        ckn: Option<String>,
        /// Hemlig nyckel för hela kabeln, 32 eller 64 hexsiffror.
        #[serde(default)]
        cak: Option<String>,
        /// Hemlig nyckel bara för `device`s ände (`""` = ta bort den).
        #[serde(default)]
        local_cak: Option<String>,
        #[serde(default)]
        encrypt: Option<bool>,
        /// `gcm-aes-128` (MKA) eller `gcm-aes-256` (fasta nycklar).
        #[serde(default)]
        cipher: Option<String>,
        #[serde(default)]
        replay: Option<bool>,
        #[serde(default)]
        window: Option<u32>,
        /// Enhetens nyckelkedja, vars nyckel sätts på `device`s ände.
        #[serde(default)]
        key_chain: Option<String>,
        /// Enhetens MKA-policy.
        #[serde(default)]
        policy: Option<String>,
    },
    /// Nyckelkedja för MACsec på `device` (`key chain NAMN macsec`).
    SetKeyChain {
        device: String,
        name: String,
        #[serde(default)]
        ckn: Option<String>,
        #[serde(default)]
        cak: Option<String>,
        #[serde(default)]
        remove: bool,
    },
    /// MKA-policy på `device`.
    SetMkaPolicy {
        device: String,
        name: String,
        #[serde(default)]
        cipher: Option<String>,
        #[serde(default)]
        encrypt: Option<bool>,
        #[serde(default)]
        replay: Option<bool>,
        #[serde(default)]
        window: Option<u32>,
        #[serde(default)]
        remove: bool,
    },
    /// Länkaggregering: alla kablar mellan två enheter blir ett bond
    /// (`lacp` eller `active-backup`), eller vanliga kablar igen (`off`).
    SetBond {
        a: String,
        b: String,
        mode: String,
    },
    /// Länkaggregering mot två switchar (MLAG): alla kablar från `device` till
    /// de två switcharna (`lacp`, `active-backup` eller `off`).
    SetMlag {
        device: String,
        switch_a: String,
        switch_b: String,
        mode: String,
    },
    /// Ändra gränssnittet `iface` på enheten `device` (fält som är `None` lämnas).
    SetInterface {
        device: String,
        iface: String,
        /// VRF:en gränssnittet hör till (tom = den vanliga tabellen).
        vrf: Option<String>,
        addrs: Option<Vec<String>>,
        mtu: Option<u32>,
        up: Option<bool>,
        vlan: Option<VlanMode>,
        bridged: Option<bool>,
        /// IPv6 av sig självt: `off`, `slaac` eller `dhcp6`.
        auto6: Option<Auto6>,
        /// Fri text om porten; tom tar bort den. Påverkar inte bygget.
        #[serde(default)]
        description: Option<String>,
        /// Bara för en port i en switch: port security på (sant) eller av
        /// (falskt). De andra port security-fälten slår också på den.
        port_security: Option<bool>,
        /// Bara för en port i en switch: högsta antalet MAC-adresser
        /// (1-4096), statiska inräknade.
        port_security_max_macs: Option<u16>,
        /// Bara för en port i en switch: de tillåtna MAC-adresserna.
        /// Ersätter listan.
        port_security_allowed: Option<Vec<String>>,
        /// Bara för en port i en switch: lärda adresser ligger kvar (sticky).
        port_security_sticky: Option<bool>,
        /// Bara för en port i en switch: åtgärden vid en överträdelse.
        port_security_action: Option<PortSecurityAction>,
        /// Bara för en port i en switch: kräv 802.1X-inloggning.
        dot1x: Option<bool>,
        /// Bara för en dator eller router: logga in med 802.1X som det här
        /// namnet (tomt = ingen inloggning).
        dot1x_identity: Option<String>,
        /// Lösenordet för 802.1X-inloggningen (tomt = `natlabb`).
        dot1x_password: Option<String>,
        /// Bara för en port med 802.1X: MAC-inloggning (MAB).
        #[serde(default)]
        mab: Option<bool>,
        /// Sekunder utan 802.1X innan MAC-inloggning eller gäst-VLAN (0 = 10).
        #[serde(default)]
        mab_wait: Option<u16>,
        /// Bara för en port med 802.1X: gäst-VLAN (0 = inget).
        #[serde(default)]
        guest_vlan: Option<u16>,
        /// Bara för en port med 802.1X: VLAN efter nekad inloggning (0 = inget).
        #[serde(default)]
        fail_vlan: Option<u16>,
        /// Bara för en dator eller router: fast MAC-adress (tomt = ny vid varje bygge).
        #[serde(default)]
        mac: Option<String>,
        /// Bara för en dator eller router vars länk går till en accesspunkt:
        /// trådlöst (sant) eller kabel (falskt).
        #[serde(default)]
        wifi: Option<bool>,
        /// Datorns trådlösa lösenord (tomt = accesspunktens).
        #[serde(default)]
        wifi_password: Option<String>,
        /// Nätet datorn loggar in på (tomt = accesspunktens första).
        #[serde(default)]
        wifi_ssid: Option<String>,
        /// Användarnamnet i ett trådlöst nät med Enterprise-skydd.
        #[serde(default)]
        wifi_user: Option<String>,
        /// Bara för en port i en switch: kostnaden i spanning tree
        /// (1-65535, 0 = standard).
        #[serde(default)]
        stp_cost: Option<u32>,
        /// Bara för en port i en switch: prioriteten i spanning tree
        /// (0-240 i steg om 16).
        #[serde(default)]
        stp_priority: Option<u8>,
        /// Bara för en accessport i en switch: röst-VLAN (1-4094, 0 = inget).
        #[serde(default)]
        voice_vlan: Option<u16>,
        /// Bara i en enhet med egen namnrymd: QoS för det som skickas ut.
        /// Ersätter hela inställningen; `{}` tar bort den.
        #[serde(default)]
        qos: Option<crate::qos::Qos>,
    },
    /// Spanning tree på en switch (fält som är `None` lämnas).
    /// `interface vlan N` på en switch: skapar routern `<namn>-l3` och
    /// trunken när de saknas.
    SetSvi {
        device: String,
        vlan: u16,
        /// Adresserna (`10.0.0.1/24`). Ersätter de som finns.
        #[serde(default)]
        addrs: Option<Vec<String>>,
        /// `shutdown`.
        #[serde(default)]
        down: Option<bool>,
        #[serde(default)]
        remove: bool,
    },
    SetSwitch {
        name: String,
        /// VLAN-namn. Ersätter alla.
        #[serde(default)]
        vlan_names: Option<Vec<(u16, String)>>,
        stp: Option<bool>,
        rstp: Option<bool>,
        /// MSTP med region och instanser (slår på RSTP). Utan region och
        /// instanser stängs det av.
        #[serde(default)]
        mstp: Option<crate::mstp::Mstp>,
        /// QinQ (802.1ad): operatörsswitch med kundportar.
        #[serde(default)]
        qinq: Option<bool>,
        /// 0-61440 i steg om 4096.
        priority: Option<u16>,
        /// Sekunder, 4-30. 0 = standard (15).
        forward_delay: Option<u8>,
    },
    /// Gästportalerna på en router: ersätter listan (tom tar bort dem).
    SetPortals {
        device: String,
        portals: Vec<crate::gastportal::Portal>,
    },
    /// SD-WAN: ersätter hela nätet (`null` tar bort det). Enheterna anges med namn.
    SetSdwan {
        sdwan: Option<SdwanSpec>,
    },
    /// Ändra ett Kubernetes-klusters inställningar (fält som är `None` lämnas).
    SetCluster {
        cluster: String,
        version: Option<String>,
        pod_cidr: Option<String>,
        service_cidr: Option<String>,
        token: Option<String>,
        /// Sekunder innan poddar flyttas från en nod som slutat svara (0 = 300).
        failover_seconds: Option<u32>,
        /// Apparna; ersätter listan.
        apps: Option<Vec<crate::k8s::App>>,
    },
    /// Ändra enhetens inställningar (fält som är `None` lämnas).
    SetDevice {
        name: String,
        /// Bara för en nod med egen namnrymd: VRF:erna (skilda routingtabeller).
        /// Ersätter listan; en tom lista tar bort dem.
        vrfs: Option<Vec<String>>,
        /// OSPF och BGP per VRF. Ersätter listan.
        vrf_routing: Option<Vec<crate::vrf::VrfRouting>>,
        /// Statiska rutter i VRF:er. Ersätter dem; rutterna i den vanliga
        /// tabellen lämnas.
        vrf_routes: Option<Vec<crate::model::Route>>,
        /// Bara för en nod med egen namnrymd: internetlänkar med hälsokontroll.
        /// En tom länklista tar bort dem.
        wan: Option<crate::wan::Wan>,
        /// MPLS med L3VPN. Tom loopback stänger av.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mpls: Option<crate::mpls::Mpls>,
        /// DHCPv6-PD: delar ut prefix. Tomt `iface` stänger av.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pd_server: Option<crate::pd::PdServer>,
        /// DHCPv6-PD: begär ett prefix. Tomt `iface` stänger av.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pd_client: Option<crate::pd::PdClient>,
        /// SRv6 i routern. Ersätter den gamla inställningen.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        srv6: Option<crate::srv6::Srv6>,
        /// Stänger av SRv6.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        srv6_off: Option<bool>,
        /// BFD-tiderna i routern (FRR bfdd). BFD slås på per OSPF-gränssnitt,
        /// BGP-granne eller IS-IS-gränssnitt med fältet `bfd`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bfd: Option<crate::bfd::Bfd>,
        /// Regler för policybaserad routing. Ersätter listan.
        policy: Option<Vec<crate::wan::PolicyRule>>,
        /// route-map för policybaserad routing. Ersätter listan.
        #[serde(default)]
        route_maps: Option<Vec<crate::wan::routemap::RouteMap>>,
        /// `ip policy route-map` per gränssnitt. Ersätter listan.
        #[serde(default)]
        ip_policy: Option<Vec<crate::wan::routemap::IfPolicy>>,
        /// `ip domain-name`: sökdomänen i `resolv.conf` (tom tar bort den).
        #[serde(default)]
        domain_name: Option<String>,
        /// IS-IS: `true`/`false`, eller alla inställningar (ersätter dem; utan
        /// gränssnitt deltar alla).
        isis: Option<IsisSet>,
        /// BGP EVPN med VXLAN (en leaf eller spine). Ersätter inställningarna;
        /// tom `loopback` stänger av.
        evpn: Option<crate::evpn::Evpn>,
        /// LLDP (grannupptäckt) på enheten.
        #[serde(default)]
        lldp: Option<bool>,
        /// PIM-SM på en router (IPv4). `false` stänger av.
        pim: Option<PimSet>,
        /// IGMP snooping på en switch. `false` tar bort inställningen.
        multicast: Option<McastSet>,
        gateway: Option<String>,
        /// IPv6-standardgateway (tom = ingen). Bara för en nod med egen namnrymd.
        gateway6: Option<String>,
        /// IPv6 på (sant) eller avstängt (falskt) i enheten.
        ipv6: Option<bool>,
        /// Bara för en router: router advertisements och DHCPv6 per
        /// gränssnitt. Ersätter listan; en tom lista tar bort den.
        router_advertisements: Option<Vec<RaServer>>,
        forwarding: Option<bool>,
        nft: Option<String>,
        /// Bara för en nod med egen namnrymd: WAN-gränssnittet för NAT
        /// (tomt = inget WAN).
        nat_iface: Option<String>,
        /// Bara för en nod med egen namnrymd: standardbrandväggen.
        firewall: Option<bool>,
        /// Bara för en nod med egen namnrymd: maskering av IPv6 (NAT66) ut
        /// genom `nat_iface`.
        nat66: Option<bool>,
        /// NAT64 på en router (IPv6-datorer når IPv4). `false` stänger av.
        nat64: Option<Nat64Set>,
        /// DNS64-prefixet för en Bind9-server (tom = av).
        service_dns64: Option<String>,
        /// Bara för en nod med egen namnrymd: portvidarebefordran, som
        /// `"WAN-port:protokoll:intern adress:intern port"` (t.ex.
        /// `"8080:tcp:10.0.0.10:80"` eller `"8080:tcp:[fd00::10]:80"`).
        /// Ersätter listan.
        forward_ports: Option<Vec<String>>,
        /// Bara för en nod med egen namnrymd: brandväggens zoner, som
        /// `"namn:gränssnitt:policy"` (t.ex. `"inside:eth0:neka"`; flera
        /// gränssnitt skiljs med kommatecken). Ersätter listan.
        firewall_zones: Option<Vec<String>>,
        /// Bara för en nod med egen namnrymd: brandväggens regler, som
        /// `"zon in:zon ut:protokoll:port:åtgärd[:logga]"` (t.ex.
        /// `"inside:outside:tcp:443:tillåt:logga"`). Ersätter listan.
        firewall_rules: Option<Vec<String>>,
        /// Bara för VM: nätverkssystemet (`mikrotik`, `opnsense`, `vyos` eller
        /// `none` för en vanlig VM).
        vm_system: Option<String>,
        /// Bara för VM: avbild ur katalogen, gästens adresser och gateway.
        vm_image: Option<String>,
        vm_addrs: Option<Vec<String>>,
        vm_gateway: Option<String>,
        /// Bara för VM: starta från nätverket (PXE).
        vm_netboot: Option<bool>,
        /// Bara för Azure-VM: vilken VM i Azure enheten är. Byter man VM glöms
        /// den gamla anslutningen (publik nyckel och adress).
        azure_vm: Option<AzureVm>,
        /// Bara för Azure-VM: labbadresser inuti VM:en (`192.168.1.50/24`).
        azure_addrs: Option<Vec<String>>,
        /// Bara för Azure-VM: extra rutter inuti VM:en (`192.168.2.0/24 via 192.168.1.1`).
        azure_routes: Option<Vec<String>>,
        /// Bara för Azure-VM: UDP-port för WireGuard i VM:en (0 = standard).
        azure_port: Option<u16>,
        /// Bara för AWS: vilken EC2-instans enheten är. Byter man instans glöms
        /// den gamla anslutningen (publik nyckel och adress).
        aws_instance: Option<AwsInstance>,
        /// Bara för AWS: labbadresser inuti instansen (`192.168.1.50/24`).
        aws_addrs: Option<Vec<String>>,
        /// Bara för AWS: extra rutter inuti instansen.
        aws_routes: Option<Vec<String>>,
        /// Bara för AWS: UDP-port för WireGuard i instansen (0 = standard).
        aws_port: Option<u16>,
        /// Bara för Container: `docker` eller `podman`.
        engine: Option<Engine>,
        /// Bara för Container: avbild (`alpine:latest`).
        image: Option<String>,
        /// Bara för Container: kommando som ersätter avbildens (tom lista = avbildens eget).
        command: Option<Vec<String>>,
        /// Bara för Container: namnet hos Docker/Podman (tomt = enhetens namn).
        container_name: Option<String>,
        /// Bara för Container: en container som redan finns och som bara kopplas in.
        existing: Option<bool>,
        /// Bara för Container: Kubernetes-nod, `"server"`, `"agent"` eller `"off"`.
        kubernetes: Option<String>,
        /// Bara för en Kubernetes-nod: klustrets namn (tomt = `kluster`).
        k8s_cluster: Option<String>,
        /// Bara för en nod med namnrymd: motorn för nodens första tjänst
        /// (Nginx, Apache, Bind9 eller Dnsmasq). Skapar tjänsten om den saknas,
        /// och sätter tjänsteslaget efter motorn.
        service_engine: Option<ServiceEngine>,
        /// Bara för en nod med namnrymd: porten för nodens första tjänst
        /// (0 = tjänstens standardport). Skapar tjänsten om den saknas.
        service_port: Option<u16>,
        /// Bara för en nod med namnrymd: egen HTML till den första tjänstens
        /// startsida (tom = en enkel sida med nodens namn och adress).
        service_page: Option<String>,
        /// Bara för en DNS-tjänst: zonerna (med poster). Ersätter listan.
        service_zones: Option<Vec<Zone>>,
        /// Bara för en DNS-tjänst: posterna i den första zonen. Ersätter listan.
        service_records: Option<Vec<DnsRecord>>,
        /// Bara för en DNS-tjänst: DNS-servrar som frågor skickas vidare till.
        /// Ersätter listan; tom lista = ingen vidarebefordran.
        service_forwarders: Option<Vec<String>>,
        /// Bara för en DNS-tjänst: adressen servern lyssnar på (tom = alla).
        service_listen: Option<String>,
        /// Bara för en lastbalanserare: servrarna trafiken delas mellan
        /// (adress och port). Ersätter listan.
        service_backends: Option<Vec<Backend>>,
        /// Bara för en lastbalanserare: hur backend-servrarna väljs.
        service_algorithm: Option<BalanceAlgorithm>,
        /// Bara för en lastbalanserare: kontrollera att backend-servrarna svarar.
        service_health_check: Option<bool>,
        /// Bara för en databasserver: databasens namn (tomt = `natlabb`).
        service_database: Option<String>,
        /// Bara för en databasserver: användaren (tom = `natlabb`).
        service_db_user: Option<String>,
        /// Bara för en databasserver: lösenordet (tomt = `natlabb`).
        service_db_password: Option<String>,
        /// Näten som får ansluta (CIDR): för en databasserver klienterna,
        /// för en proxyserver klienterna som får använda den. Ersätter listan.
        service_allowed_networks: Option<Vec<String>>,
        /// Bara för en proxyserver: domänerna den nekar. Ersätter listan.
        service_blocked_domains: Option<Vec<String>>,
        /// Bara för en e-postserver: domänen, t.ex. `norr.lab` (tom = `natlabb.lab`).
        service_mail_domain: Option<String>,
        /// Bara för en domänkontrollant: domännamnet, t.ex. `labb.test`.
        #[serde(default)]
        service_realm: Option<String>,
        /// Bara för en domänkontrollant: NetBIOS-namnet (tomt = första ledet).
        #[serde(default)]
        service_netbios: Option<String>,
        /// Bara för en domänkontrollant: Administratörens lösenord.
        #[serde(default)]
        service_admin_password: Option<String>,
        /// Bara för en domänkontrollant: organisationsenheter med användare.
        #[serde(default)]
        service_ous: Option<Vec<LdapGroup>>,
        /// Bara för en Samba-filserver: gå med i den här domänen (tomt = nej).
        #[serde(default)]
        service_ad_realm: Option<String>,
        /// Datorn är med i den här domänen (tomt = nej).
        #[serde(default)]
        ad_realm: Option<String>,
        /// Bara för en e-postserver eller katalogserver: brevlådorna eller
        /// användarna (namn, fullständigt namn och lösenord). Ersätter listan.
        service_accounts: Option<Vec<Account>>,
        /// Bara för en katalogserver: bas-DN, t.ex. `dc=skolan,dc=lab`.
        service_base_dn: Option<String>,
        /// Bara för en katalogserver: grupperna med medlemmar. Ersätter listan.
        service_groups: Option<Vec<LdapGroup>>,
        /// Bara för en filserver: utdelningarna. Ersätter listan.
        service_shares: Option<Vec<Share>>,
        /// Bara för en RADIUS-server: den delade hemligheten med switcharna.
        service_radius_secret: Option<String>,
        /// Bara för en RADIUS-server: MAC-adresser som får logga in utan
        /// 802.1X, med valfritt namn och VLAN. Ersätter listan.
        #[serde(default)]
        service_mac_accounts: Option<Vec<MacAccount>>,
        /// Bara för en telefonväxel: numret som ringer alla telefoner (tomt = ingen).
        #[serde(default)]
        service_ring_group: Option<String>,
        /// Gör datorn till en IP-telefon med det här numret (tomt = ingen telefon).
        #[serde(default)]
        phone_number: Option<String>,
        #[serde(default)]
        phone_name: Option<String>,
        /// SIP-lösenordet (tomt = `natlabb`).
        #[serde(default)]
        phone_password: Option<String>,
        /// Växelns namn eller adress (tomt = ritningens växel).
        #[serde(default)]
        phone_pbx: Option<String>,
        /// Bara för en RPKI-server: ROA:erna (nät, maxlängd och AS). Ersätter listan.
        service_roas: Option<Vec<crate::rpki::Roa>>,
        /// Bara för en RPKI-server: true ersätter ROA:erna med förslag ur
        /// ritningens BGP-routrar.
        suggest_roas: Option<bool>,
        /// Gör en dator (Pc) till en IoT-enhet: `temperatur`, `fukt`,
        /// `rorelse`, `effekt`, `lampa`, `flakt`, `las` eller `ventil`
        /// (tom = ingen IoT-enhet).
        #[serde(default)]
        iot_kind: Option<String>,
        /// Mäklarens namn eller adress (tomt = ritningens mäklare).
        #[serde(default)]
        iot_broker: Option<String>,
        #[serde(default)]
        iot_user: Option<String>,
        /// Lösenordet hos mäklaren (tomt = `natlabb`).
        #[serde(default)]
        iot_password: Option<String>,
        /// Grundämnet (tomt = `iot/<namn>`).
        #[serde(default)]
        iot_topic: Option<String>,
        /// Sekunder mellan sensorns mätningar (0 = 5).
        #[serde(default)]
        iot_interval: Option<u32>,
        /// Zonen enligt Purdue: `kontor`, `dmz`, `drift`, `styrning` (tom = ingen).
        #[serde(default)]
        zone: Option<String>,
        /// Styrenhet: `{process, port, unit}`, eller `false` för att ta bort.
        #[serde(default)]
        plc: Option<serde_json::Value>,
        /// Operatörspanel: `{plcs, via, interval}`, eller `false`.
        #[serde(default)]
        hmi: Option<serde_json::Value>,
        /// Modbusfilter: `{targets, rules}`, eller `false`.
        #[serde(default)]
        modbus_filter: Option<serde_json::Value>,
        /// Bara för en MQTT-mäklare: tillåt anonyma anslutningar.
        #[serde(default)]
        mqtt_anonymous: Option<bool>,
        #[serde(default)]
        mqtt_acl: Option<Vec<crate::iot::MqttAcl>>,
        #[serde(default)]
        mqtt_rules: Option<Vec<crate::iot::MqttRule>>,
        /// Bara för en switch: managementadressen med prefix för 802.1X
        /// (tom = ta bort switchens 802.1X-inställningar).
        dot1x_address: Option<String>,
        /// Bara för en Linuxswitch: RADIUS-serverns adress.
        dot1x_server: Option<String>,
        /// Bara för en Linuxswitch: delad hemlighet med RADIUS-servern.
        dot1x_secret: Option<String>,
        /// Bara för en Linuxswitch: managementbenets VLAN (0 = inget särskilt).
        dot1x_vlan: Option<u16>,
        /// Bara för en switch: portspeglingens sessioner. Ersätter listan (tom =
        /// ingen spegling).
        mirrors: Option<Vec<Mirror>>,
        /// Bara för en switch: DHCP snooping och ARP-inspektion på eller av.
        snooping: Option<bool>,
        /// Bara för en switch: de betrodda portarna. Slår på snoopingen.
        snooping_trusted: Option<Vec<String>>,
        /// Bara för en switch: högsta antal ARP- och DHCP-paket per sekund från
        /// en obetrodd port (0 = ingen gräns). Slår på snoopingen.
        snooping_rate_limit: Option<u32>,
        /// Bara för en switch: RA Guard på eller av. Delar de betrodda portarna.
        ra_guard: Option<bool>,
        /// Bara för en switch: DHCPv6 Guard på eller av. Delar de betrodda portarna.
        dhcp6_guard: Option<bool>,
        /// Bara för en databasserver: SQL som körs mot databasen vid start.
        service_sql: Option<String>,
        /// Bara för en IDS/IPS-tjänst: läget, `ids` (larm) eller `ips` (inline,
        /// stoppar).
        service_ids_mode: Option<IdsMode>,
        /// Bara för en IDS/IPS-tjänst: gränssnittet i enheten som IDS:en lyssnar
        /// på (tomt = `eth0`).
        service_ids_iface: Option<String>,
        /// Bara för en IDS/IPS-tjänst: reglerna (namn, på/av, åtgärd, protokoll,
        /// port och text). Ersätter listan; tom lista = inga regler.
        service_ids_rules: Option<Vec<IdsRule>>,
        /// Bara för en VPN-gateway: läget, `site-to-site` (plats-till-plats)
        /// eller `remote-access` (fjärråtkomst).
        service_vpn_mode: Option<VpnMode>,
        /// Bara för en VPN-gateway: gatewayns adress i tunneln med prefix
        /// (t.ex. `10.99.0.1/24`; tom = ingen).
        service_vpn_address: Option<String>,
        /// Bara för en VPN-gateway: nät (CIDR) som routas genom tunneln.
        /// Ersätter listan.
        service_vpn_networks: Option<Vec<String>>,
        /// Bara för en VPN-gateway i fjärråtkomstläge: gatewayn en dator
        /// kopplar upp sig mot (adress eller namn; tom = ingen).
        service_vpn_gateway: Option<String>,
        /// Bara för en IPsec-gateway: den förhandsdelade nyckeln (8-64 tecken).
        /// Tom = en slumpmässig nyckel för varje bygge. Näten bakom gatewayn sätts
        /// med `service_vpn_networks`. Gör nodens första tjänst till en
        /// IPsec-gateway (strongSwan) om den inte är det.
        ipsec_psk: Option<String>,
        /// Bara för en IPsec-gateway: krypteringsförslaget för IKE och ESP, t.ex.
        /// `aes256-sha256-modp2048`. Tom = standardförslaget.
        ipsec_proposal: Option<String>,
        /// Bara för en IPsec-gateway: inloggningen, `psk` eller `certificate`.
        ipsec_auth: Option<IpsecAuth>,
        /// Bara för en IPsec-gateway med certifikat: `normal`, `expired`,
        /// `wrong-ca`, `revoked` eller `wrong-identity`.
        ipsec_cert: Option<IpsecCert>,
        /// Bara för en webbserver eller lastbalanserare: HTTPS på port 443
        /// med ett certifikat från labbets CA.
        service_https: Option<bool>,
        /// Vilket certifikat HTTPS får: `normal`, `expired`, `wrong-name`
        /// eller `unknown-ca`.
        service_web_cert: Option<crate::model::WebCert>,
        /// Bara för en DNS-server med Bind9: signera zonerna med DNSSEC.
        service_dnssec_sign: Option<bool>,
        /// Signera med utgångna signaturer, så att valideringen misslyckas.
        service_dnssec_broken: Option<bool>,
        /// Bara för en DNS-server med Bind9: validera labbets signerade zoner.
        service_dnssec_validate: Option<bool>,
        /// OSPF (FRR) på eller av. Något av de andra `ospf_`-fälten slår också
        /// på OSPF. När det slås på utan `ospf_ifaces` deltar alla gränssnitt
        /// med adress, och vidarebefordran slås på.
        ospf: Option<bool>,
        /// Router-id, t.ex. `1.1.1.1` (tom = nodens högsta IPv4-adress, utan
        /// sådan ett som härleds ur noden).
        ospf_router_id: Option<String>,
        /// Gränssnitten som deltar i OSPF. Ersätter listan.
        ospf_ifaces: Option<Vec<crate::frr::OspfIface>>,
        /// Annonsera nodens standardrutt till grannarna.
        ospf_default_originate: Option<bool>,
        /// Sekunder mellan hello-paketen (0 = standard 10 s).
        ospf_hello: Option<u16>,
        /// Virtuella gatewayadresser med VRRP (keepalived). Ersätter listan;
        /// tom lista = av. När den sätts slås vidarebefordran på.
        vrrp: Option<Vec<crate::vrrp::VrrpInstance>>,
        /// EIGRP (hela inställningen ersätts). `asn` 0 = av. När den sätts
        /// slås vidarebefordran på.
        eigrp: Option<crate::eigrp::Eigrp>,
        /// Virtuella gatewayadresser med HSRP. Ersätter listan; tom lista = av.
        /// När den sätts slås vidarebefordran på.
        hsrp: Option<Vec<crate::hsrp::HsrpGroup>>,
        /// PPPoE-uppringning (kundrouter). Tomt `iface` = av.
        pppoe: Option<crate::pppoe::PppoeClient>,
        /// PPPoE-leverantör. Tomt `iface` = av.
        pppoe_server: Option<crate::pppoe::PppoeServer>,
        /// GRE-tunnlar. Ersätter listan; tom lista = inga.
        gre: Option<Vec<crate::gre::Gre>>,
        /// DMVPN (nav eller kontor). Tomt `tunnel` = av.
        dmvpn: Option<crate::dmvpn::Dmvpn>,
        /// Trådlös accesspunkt på en värd. Tomt `ssid` = av.
        ap: Option<crate::wifi::ApConfig>,
        /// BGP (FRR) på eller av. Något av de andra `bgp_`-fälten slår också
        /// på BGP. Utan `bgp_asn` blir AS-numret 65001.
        bgp: Option<bool>,
        /// Det egna AS-numret.
        bgp_asn: Option<u32>,
        /// Router-id för BGP (tom = nodens högsta adress).
        bgp_router_id: Option<String>,
        /// Grannarna. Ersätter listan.
        bgp_neighbors: Option<Vec<crate::frr::BgpNeighbor>>,
        /// Näten som annonseras, IPv4 eller IPv6. Ersätter listan.
        bgp_networks: Option<Vec<String>>,
        bgp_redistribute_connected: Option<bool>,
        bgp_redistribute_ospf: Option<bool>,
        /// Ursprungskontroll med RPKI: off, mark, reject eller prefer.
        bgp_rpki: Option<crate::rpki::Mode>,
        /// RPKI-servrarna i turordning (nodnamn eller IPv4-adress).
        bgp_rpki_servers: Option<Vec<String>>,
        /// RIP (version 2, och RIPng för gränssnitt med IPv6) på eller av. `rip_ifaces` och `rip_update` slår också på RIP.
        rip: Option<bool>,
        /// Gränssnitten som deltar i RIP. Ersätter listan.
        rip_ifaces: Option<Vec<crate::frr::RipIface>>,
        /// Sekunder mellan uppdateringarna (0 = standard 30 s).
        rip_update: Option<u16>,
        /// Bara för en nod med namnrymd: namnservrarna i nodens egen
        /// `resolv.conf` (`/etc/netns/<nod>/resolv.conf`). Ersätter listan;
        /// tom lista = ta bort filen. Datorns egen `/etc/resolv.conf` rörs aldrig.
        nameservers: Option<Vec<String>>,
        /// Bara för en nod med namnrymd: tidsservrarna (IPv4) noden synkar mot.
        /// Ersätter listan; tom lista = ingen tidssynk.
        ntp_servers: Option<Vec<String>>,
        /// Bara för en nod med namnrymd: loggservern (IPv4) noden skickar sina
        /// loggar till. Tom = skicka inget.
        syslog_server: Option<String>,
        /// Bara för en nod med namnrymd: skicka loggarna med TCP i stället för UDP.
        syslog_tcp: Option<bool>,
        /// Flödesexport från en router, dator eller switch till en
        /// flödesinsamlare. Tom `collector` stänger av.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow_export: Option<FlowSettings>,
        /// Bara router och switch: SSH till kommandoraden. `users` ersätter
        /// listan; ett tomt eller dolt lösenord behåller det gamla.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssh: Option<SshSettings>,
        /// Gör nodens första tjänst till en åtkomstgateway (zero trust) och
        /// ersätter dess användare och program.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_zero_trust: Option<Box<crate::zerotrust::ZtSpec>>,
        /// Bara för en TACACS+-server (läggs till om den saknas): nyckel,
        /// grupper och användare. Ersätter allt; en tom eller dold nyckel eller
        /// ett lösenord behåller det gamla.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_tacacs: Option<Box<crate::aaa::TacacsConfig>>,
        /// Gör nodens första tjänst till en webbrandvägg och ersätter dess
        /// inställningar. Servrarna bakom anges med `service_backends`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_waf: Option<Box<crate::waf::WafConfig>>,
        /// DNS-serverns DoT, DoH och kanariedomän; ersätter valen.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_dns_tls: Option<Box<crate::kryptdns::DnsTls>>,
        /// Hur noden frågar sina namnservrar: plain, dot eller doh.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_via: Option<crate::kryptdns::DnsVia>,
        /// Routerns regler för DNS (spärr och omstyrning). Tomt tar bort dem.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_policy: Option<Box<crate::kryptdns::DnsPolicy>>,
        /// Bara för en SNMP-agent eller övervakare: communitysträngen (1-32
        /// tecken; tom = `natlabb`).
        service_community: Option<String>,
        /// Bara för en övervakare: adresserna (IPv4) till SNMP-agenterna.
        /// Ersätter listan. Gör nodens första tjänst till en övervakare om
        /// ingen motor angavs.
        service_targets: Option<Vec<String>>,
        /// SIEM:ets regler (ersätter listan, tom = de förvalda).
        #[serde(default)]
        service_siem_rules: Option<Vec<crate::siem::Rule>>,
        /// Mätvärden på eller av (för en nod med egen namnrymd), se `crate::matvarden`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metrics: Option<bool>,
        /// Ping och HTTP-prober från noden. Ersätter listan och slår på Mätvärden.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metrics_probes: Option<Vec<crate::matvarden::Probe>>,
        /// Prometheus inställningar och larmregler. Skapar tjänsten om den saknas.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prometheus: Option<PromChange>,
        /// Gör containern till Grafana eller tillbaka.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grafana: Option<bool>,
    },
    /// Statiska rutter i den vanliga tabellen i en nod med egen namnrymd.
    /// Ersätter dem; rutterna i VRF:er lämnas.
    SetStaticRoutes {
        device: String,
        routes: Vec<crate::model::Route>,
    },
    /// VLAN-undergränssnittet `iface.vid` (router på en pinne). Skapas om det
    /// saknas; fält som är `None` lämnas.
    SetSubInterface {
        device: String,
        iface: String,
        vid: u16,
        addrs: Option<Vec<String>>,
        vrf: Option<String>,
        #[serde(default)]
        remove: bool,
    },
    /// Otaggat VLAN på en trunkport i en switch (0 = inget).
    SetNativeVlan {
        device: String,
        iface: String,
        vlan: u16,
    },
    /// DHCP-servrarna och DHCP-reläet i en nod. Det som är `None` lämnas; ett
    /// relä utan gränssnitt tas bort.
    /// Skriv om en access-lista (en rad per regel, som i kommandoraden), eller
    /// ta bort den (`entries` saknas). Se `crate::acl`.
    SetAcl {
        device: String,
        /// Nummer (1-199, 1300-2699) eller namn.
        name: String,
        /// Extended eller standard. Numret avgör; för ett namn behövs det.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extended: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entries: Option<Vec<String>>,
        /// IPv6-lista (`ipv6 access-list`): alltid namngiven.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        ipv6: bool,
    },
    /// `ip access-group`: listan på ett gränssnitt i riktningen `in` eller
    /// `out`. Tom `acl` tar bort den.
    SetAccessGroup {
        device: String,
        iface: String,
        direction: String,
        acl: String,
        /// `ipv6 traffic-filter` i stället för `ip access-group`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        ipv6: bool,
    },
    /// `ip nat inside source list`: listan som säger vad NAT översätter.
    /// Tom = allt.
    SetNatList {
        device: String,
        acl: String,
    },
    SetDhcp {
        device: String,
        servers: Option<Vec<crate::model::DhcpServer>>,
        relay: Option<crate::model::DhcpRelay>,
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

/// Prometheus inställningar i `Edit::SetDevice`. Fält som saknas lämnas.
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PromChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrape_secs: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_hours: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mb: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_down: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_down: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbour_down: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_secs: Option<u16>,
}

impl PromChange {
    fn apply(&self, s: &mut crate::matvarden::PromSettings) {
        macro_rules! set {
            ($($from:ident => $to:expr),*) => {$(if let Some(v) = self.$from { $to = v; })*};
        }
        set!(scrape_secs => s.scrape_secs, retention_hours => s.retention_hours, max_mb => s.max_mb,
             device_down => s.alerts.device_down, link_down => s.alerts.link_down,
             neighbour_down => s.alerts.neighbour_down, loss_percent => s.alerts.loss_percent,
             latency_ms => s.alerts.latency_ms, for_secs => s.alerts.for_secs);
    }
}

/// Ändringen av SSH-inställningarna i `set_device`.
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SshSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<Vec<crate::model::SshUser>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_secret: Option<String>,
    /// `ip scp server enable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scp: Option<bool>,
    /// Ersätter AAA-inställningarna; en tom eller dold nyckel behåller den gamla.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaa: Option<crate::aaa::Aaa>,
    /// `netconf-yang`: NETCONF (subsystemet `netconf` och port 830).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netconf: Option<bool>,
    /// `restconf`: RESTCONF över HTTPS (port 443).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restconf: Option<bool>,
    /// `gnxi`: gNMI med TLS (port 9339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gnmi: Option<bool>,
}

/// Inställningarna efter ändringen, kontrollerade.
fn ssh_settings(n: &crate::model::Node, s: &SshSettings) -> anyhow::Result<crate::model::Ssh> {
    use anyhow::bail;
    if !crate::ssh::supported(n.kind) {
        bail!("SSH finns bara på routrar och switchar.");
    }
    let mut ssh = n.ssh.clone();
    if let Some(on) = s.enabled {
        ssh.enabled = on;
    }
    if let Some(users) = &s.users {
        if users.len() > crate::ssh::USERS_MAX {
            bail!("Högst {} SSH-användare.", crate::ssh::USERS_MAX);
        }
        let mut seen = std::collections::BTreeSet::new();
        for u in users {
            if !crate::ssh::user_name_ok(&u.name) || !seen.insert(u.name.clone()) {
                bail!("Ogiltigt eller dubbelt SSH-användarnamn.");
            }
            let key_only = u.password.is_empty() && !u.keys.is_empty();
            if (!key_only && !crate::ssh::password_ok(&u.password)) || u.privilege > 15 {
                bail!(
                    "SSH-användaren {} behöver ett lösenord eller en nyckel, och en nivå 0-15.",
                    u.name
                );
            }
        }
        ssh.users = users.clone();
        for u in &mut ssh.users {
            if u.keys.len() > crate::ssh::pubkey::KEYS_MAX {
                bail!("Högst {} nycklar per användare.", crate::ssh::pubkey::KEYS_MAX);
            }
            for k in &mut u.keys {
                *k = crate::ssh::pubkey::parse(k).map_err(anyhow::Error::msg)?;
            }
        }
    }
    if let Some(secret) = &s.enable_secret {
        if !secret.is_empty() && !crate::ssh::password_ok(secret) {
            bail!("Ogiltigt enable-lösenord.");
        }
        ssh.enable_secret = secret.clone();
    }
    if let Some(on) = s.scp {
        ssh.scp = on;
    }
    if let Some(on) = s.netconf {
        ssh.netconf = on;
    }
    if let Some(on) = s.restconf {
        ssh.restconf = on;
    }
    if let Some(on) = s.gnmi {
        ssh.gnmi = on;
    }
    if let Some(aaa) = &s.aaa {
        if let Some(problem) = aaa.problems().first() {
            bail!("AAA: {problem}");
        }
        ssh.aaa = aaa.clone();
    }
    Ok(ssh)
}

/// Flödesexporten som den anges i `Edit::SetDevice`. Fält som saknas lämnas,
/// eller får standardvärdet när exporten läggs till.
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FlowSettings {
    /// Insamlarens namn eller adress. Tom = ingen export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<crate::model::FlowVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_secs: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive_secs: Option<u16>,
    /// Ersätter listan; tom = alla med kabel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interfaces: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling: Option<u16>,
}

/// Lägger `s` på nodens export.
fn flow_settings(
    t: &Topology,
    id: NodeId,
    s: &FlowSettings,
) -> anyhow::Result<Option<crate::model::FlowExport>> {
    use anyhow::{Context, bail};
    let n = t.node(id).context("enheten finns inte")?;
    if !crate::flode::can_export(n) {
        bail!("{} kan inte exportera flöden.", n.name);
    }
    let mut f = n.flow_export.clone();
    if let Some(c) = &s.collector {
        let c = c.trim();
        if c.is_empty() {
            return Ok(None);
        }
        // En adress pekar ut noden som har den.
        let (node, address) = match c.parse::<std::net::IpAddr>() {
            Ok(ip) => {
                let owner = t
                    .nodes
                    .iter()
                    .find(|n| crate::flode::addresses(t, n.id).iter().any(|a| a.0 == ip))
                    .with_context(|| format!("Ingen enhet har adressen {ip}."))?;
                (owner.id, ip.to_string())
            }
            Err(_) => (find_node(t, c)?, String::new()),
        };
        let mut new = f.unwrap_or_else(|| crate::model::FlowExport::new(node));
        new.collector = node;
        new.address = address;
        f = Some(new);
    }
    let Some(f) = &mut f else {
        bail!("Ange insamlaren (collector) först.");
    };
    let secs = |v: u16| {
        if !(1..=crate::flode::SECS_MAX).contains(&v) {
            bail!("Tiderna ska vara 1-600 sekunder.");
        }
        Ok(v)
    };
    if let Some(v) = s.version {
        f.version = v;
    }
    if let Some(v) = s.active_secs {
        f.active_secs = secs(v)?;
    }
    if let Some(v) = s.inactive_secs {
        f.inactive_secs = secs(v)?;
    }
    if let Some(v) = &s.interfaces {
        if let Some(bad) = v.iter().find(|i| !crate::dot1x::iface_ok(i.trim())) {
            bail!("Ogiltigt gränssnitt: {bad}");
        }
        f.interfaces = v.iter().map(|i| i.trim().to_string()).collect();
    }
    if let Some(v) = &s.vrf {
        let v = v.trim();
        if !v.is_empty() && !crate::dot1x::iface_ok(v) {
            bail!("Ogiltigt VRF-namn: {v}");
        }
        f.vrf = v.to_string();
    }
    if let Some(v) = s.sampling {
        if !(1..=crate::flode::SAMPLING_MAX).contains(&v) {
            bail!("Provtakten ska vara 1-1000.");
        }
        f.sampling = v;
    }
    Ok(Some(f.clone()))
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

/// En EC2-instans, som den anges i `Edit::SetDevice`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AwsInstance {
    /// Profil i AWS CLI. Tom/saknas = den som gäller annars.
    #[serde(default)]
    pub profile: Option<String>,
    /// Region. Tom/saknas = profilens.
    #[serde(default)]
    pub region: Option<String>,
    pub instance_id: String,
}

/// Förfrågningar från `natlabb mcp` till programmet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum Request {
    /// Ritningen som JSON, plus läget (byggt eller inte, direkt eller manuellt).
    GetNetwork,
    /// Gör ändringarna i ordning, som ett ångra-steg. I läget Bygg direkt byggs de sedan.
    ///
    /// Programmet får hålla kvar förfrågan tills användaren har godkänt
    /// ändringarna (de visas först), så svaret kan dröja, och användaren kan
    /// säga nej (`ok = false`, "Användaren sa nej"). Klienten bör vänta länge.
    Edit { edits: Vec<Edit> },
    /// Läs en enhets routingtabell (`data` = lista, se `routes_json`).
    Routes { device: String },
    /// Läs en switchs MAC-adresstabell (`data` = lista, se `fdb_json`).
    MacTable { device: String },
    /// Läs en enhets ARP-tabell (`data` = lista, se `neigh_json`).
    Neighbors { device: String },
    /// Följ ett paket från enheten `from` till enheten eller adressen `to`
    /// med det byggda nätets verkliga tillstånd om nätet är byggt
    /// (`data` = `trace_json`, `message` = textrapporten).
    Trace { from: String, to: String },
    /// Leta fel i hela nätet, eller bara det som rör `device`
    /// (`data` = lista av `finding_json`, `message` = textrapporten).
    Troubleshoot {
        #[serde(default)]
        device: Option<String>,
    },
    /// Återställ en port security-port i det byggda nätet: töm de inlärda
    /// adresserna, nollställ överträdelserna och slå på porten igen (starta
    /// också vakten på nytt när åtgärden är "stäng av porten").
    ResetPort { device: String, iface: String },
    /// AI:n föreslår ändringar och förklarar varför. Programmet visar dem för
    /// användaren, och svarar först när de är godkända och gjorda (`ok`), eller
    /// avvisade (`ok = false`, "Användaren sa nej"). Ritningen ändras aldrig
    /// utan ett godkännande. Att föredra framför `Edit` när ett fel åtgärdas.
    ProposeEdits { edits: Vec<Edit>, reason: String },
    /// Hastighetstest med iperf3 mellan två enheter i det byggda nätet
    /// (`data` = `speedtest::Report`, `message` = sammanfattningen).
    Speedtest {
        from: String,
        to: String,
        #[serde(default)]
        options: crate::speedtest::Options,
    },
    /// Starta trafikgeneratorn i det byggda nätet. Med `profile` (kontor, skola, hemma) väljs
    /// strömmarna om och sparas i ritningen; utan körs ritningens. Svarar när den har startat.
    TrafficStart {
        #[serde(default)]
        profile: Option<crate::trafik::Profile>,
        #[serde(default)]
        intensity: Option<crate::trafik::Intensity>,
        #[serde(default)]
        seconds: Option<u32>,
    },
    /// Stoppa trafiken.
    TrafficStop,
    /// IoT-enheternas läge, värden och meddelanden (`data` = `iot::state::Report`).
    Iot,
    /// Skicka ett kommando till ett styrdon.
    IotCommand { device: String, command: String },
    /// Styrnätet: värden, loggar och zoner (`data` = `modbus::state::Report`).
    Modbus,
    /// Skriv ett register i en styrenhet genom en operatörspanel.
    ModbusWrite {
        plc: String,
        register: String,
        value: u16,
        #[serde(default)]
        hmi: String,
    },
    /// Mätvärdena per ström (`data` = `{running, report}`).
    TrafficStatus,
    /// Händelser och larm ur SIEM:et i det byggda nätet (`data` = `siem::view::Report`).
    Siem {
        #[serde(default)]
        search: Option<String>,
        #[serde(default)]
        minutes: Option<u32>,
        #[serde(default)]
        device: Option<String>,
    },
    /// Mätvärden ur Prometheus i det byggda nätet (`data` = `matvarden::view::Answer`).
    Metrics {
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        minutes: Option<u32>,
    },
    /// Flöden ur insamlaren i det byggda nätet (`data` = `flode::view::Summary`).
    Flows {
        #[serde(default)]
        node: Option<String>,
        #[serde(default)]
        minutes: Option<u32>,
    },
    /// Åtkomstgatewayens matris, beslut och statistik (`data`).
    ZeroTrust {},
    /// Webbrandväggens händelser och statistik per regel (`data`).
    Waf {},
    /// Vem som försökt gå förbi DNS-reglerna i det byggda nätet (`data`).
    DnsAttempts {},
    /// Kör den fasta provlistan mot webbrandväggen i det byggda nätet.
    WafProbe {
        #[serde(default)]
        from: Option<String>,
    },
    /// Prova en användares åtkomst till ett program i det byggda nätet
    /// (`data` = `zerotrust::Probe`).
    ZeroTrustProbe {
        user: String,
        app: String,
        #[serde(default)]
        device: Option<String>,
    },
    /// Sänd en multicastström i det byggda nätet (`data` = `stream::Report`).
    Multicast {
        from: String,
        to: Vec<String>,
        #[serde(default)]
        options: crate::stream::Options,
    },
    /// Ring från en IP-telefon till en annan (eller till ett testnummer) i det
    /// byggda nätet. Svarar när samtalet har börjat.
    CallStart {
        from: String,
        to: String,
        #[serde(default)]
        seconds: Option<u32>,
    },
    /// Senaste samtalet, telefonernas läge och växelns samtalslista.
    Calls,
    /// Kontrollera ritningen (validate).
    Check,
    /// Förslag på adressplan för nätet `nat` (som `natlabb adressplan --nat`). Ändrar inget;
    /// `data` = `{rows, changes, review, ...}`.
    AddressPlan {
        nat: String,
        #[serde(default)]
        lank31: bool,
        #[serde(default)]
        gateway_sist: bool,
    },
    /// Vad slutar fungera utan delarna `utan`, och eller de enda felpunkterna.
    WhatIf {
        #[serde(default)]
        utan: Vec<String>,
        #[serde(default)]
        svaga_punkter: bool,
    },
    /// Rätta övningen eller uppdraget (`assistant::tutor::grade`).
    Grade,
    /// Bygg nu (i läget Bygg med knappen; i Bygg direkt väntar den tills bygget är klart).
    Build,
    /// Riv det byggda nätet.
    Teardown,
    /// Feltest i det byggda nätet: inför felen (`fel` som i `natlabb faulttest --fel`), mät mellan
    /// paren (`mellan`: "pc1,pc2") och återställ. `data` = `faulttest::Run`. Kräver samma
    /// godkännande som bygge; svarar när testet är klart.
    FaultTest {
        fel: Vec<String>,
        mellan: Vec<String>,
        #[serde(default)]
        sekunder: Option<u32>,
        /// Tjänster att också prova, "enhet:tjänst".
        #[serde(default)]
        tjanster: Vec<String>,
    },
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
    /// Är aws installerat och vem är inloggad? Svar: `data` = `{installed, identity}`.
    AwsStatus {
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        region: Option<String>,
    },
    /// Användarens EC2-instanser (`data` = lista med `problem` per instans).
    AwsListInstances {
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        region: Option<String>,
    },
    /// Förbered instansen för en AWS-enhet (öppnar en UDP-port), spara i
    /// ritningen och bygg.
    AwsConnect { device: String },
    /// Ta bort tunneln och porten för en AWS-enhet.
    AwsDisconnect { device: String },
    /// Starta instansen (kostar pengar).
    AwsStartInstance { device: String },
    /// Stäng av instansen.
    AwsStopInstance { device: String },
    /// Containrar hos Docker och Podman (som root, samma lista som i
    /// gränssnittet). `data` = lista från `container::list_json`.
    ListContainers {
        #[serde(default)]
        engine: Option<Engine>,
    },
    /// Kör labbtesterna (`data` = `labbtest::output::json`). Ändrar ingenting.
    Test {
        /// Bara mot ritningen, inte det byggda nätet.
        #[serde(default)]
        drawing_only: bool,
        /// Testets nummer eller namn; utan körs alla påslagna.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        only: Option<String>,
    },
    /// SD-WAN-tunnlarnas mätvärden, vald väg per klass och byten (`data`).
    Sdwan,
    /// Noder, poddar och tjänster i det byggda Kubernetes-klustren (`data`).
    Kubernetes {
        #[serde(default)]
        cluster: Option<String>,
        /// Med `to`: prova på riktigt från appen `from` till appen `to`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
    },
    /// Spara ritningen (och det byggda nätets läge) som en ögonblicksbild.
    SnapshotSave { name: String },
    /// Ögonblicksbilderna bredvid labbfilen (`data` = lista med `name`, `time` och `live`).
    SnapshotList,
    /// Datorerna i labbet och vilka enheter som ligger på dem (`data`).
    ListMachines,
    /// Läsning och torrkörning mot det NetBox användaren har sparat (`message`).
    /// Adress och token kan inte anges, och inget skrivs.
    Netbox {
        /// `fetch`: vad NetBox har och vad som skulle ändras i ritningen.
        /// `export_preview`: vad en lämning skulle göra.
        action: String,
        #[serde(default)]
        site: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
    /// Skillnaden mellan bilden `a` och bilden `b`, eller läget nu utan `b`.
    SnapshotDiff {
        a: String,
        #[serde(default)]
        b: Option<String>,
    },
    /// Gör en ritning av inställningar från Cisco, Junos eller RouterOS.
    /// Användaren godkänner innan den ersätter ritningen.
    #[serde(alias = "import_cisco")]
    ImportConfig {
        configs: Vec<ConfigFile>,
        /// `cisco`, `junos`, `routeros`; annars känns formatet igen.
        #[serde(default)]
        vendor: String,
    },
    /// Sätt ritningen som den var i bilden. Användaren godkänner först.
    SnapshotRestore { name: String },
    /// Lista inspelningarna bredvid labbfilen.
    RecordingList,
    /// Händelserna i en inspelning, och läget `time` sekunder in.
    RecordingShow {
        name: String,
        #[serde(default)]
        time: Option<f64>,
    },
    /// Börja spela in det byggda nätet.
    RecordingStart,
    /// Stoppa inspelningen.
    RecordingStop,
    /// Ritningen som en containerlab-fil eller Ansible-filer (`message`), utan hemligheter.
    Export { format: ExportFormat },
}

/// En fil till [`Request::ImportConfig`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ConfigFile {
    #[serde(default)]
    pub name: String,
    pub config: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Containerlab,
    Ansible,
}

/// Svaret på [`Request::ListMachines`]. ssh-målen lämnas inte ut.
pub fn recording_list(lab: &std::path::Path) -> Response {
    match crate::inspelning::list(lab) {
        Ok((all, _)) => Response {
            ok: true,
            message: crate::i18n::trf(format!("{} inspelningar.", all.len())),
            data: all
                .iter()
                .map(|e| {
                    serde_json::json!({"name": e.name, "seconds": e.seconds, "bytes": e.bytes,
                        "start": crate::journal::fmt_time(e.start)})
                })
                .collect(),
        },
        Err(e) => Response {
            ok: false,
            message: format!("{e:#}"),
            data: serde_json::Value::Null,
        },
    }
}

/// Händelserna i inspelningen `name`, och läget vid `time` sekunder.
pub fn recording_show(lab: &std::path::Path, name: &str, time: Option<f64>) -> Response {
    let read = || -> anyhow::Result<Response> {
        let rec = crate::inspelning::Recording::load(&crate::inspelning::path_of(lab, name)?)?;
        let time = time.map(|s| (s.max(0.0) * 1000.0) as u64);
        let view = crate::inspelning::uppspelare::view(&rec, time);
        Ok(Response {
            ok: true,
            message: crate::i18n::trl(&view.text()).into_owned(),
            data: serde_json::to_value(&view)?,
        })
    };
    read().unwrap_or_else(|e| Response {
        ok: false,
        message: format!("{e:#}"),
        data: serde_json::Value::Null,
    })
}

pub fn machines_reply(t: &Topology) -> Response {
    let on = |m: Option<u32>| -> Vec<&str> {
        t.nodes
            .iter()
            .filter(|n| n.machine == m)
            .map(|n| n.name.as_str())
            .collect()
    };
    let others: Vec<serde_json::Value> = t
        .machines
        .iter()
        .map(|m| serde_json::json!({"name": m.name, "address": m.address, "devices": on(Some(m.id))}))
        .collect();
    Response {
        ok: true,
        message: if others.is_empty() {
            "Labbet ligger på den här datorn. Användaren lägger till datorer under Nät, Datorer.".into()
        } else {
            format!("{} andra datorer.", others.len())
        },
        data: serde_json::json!({"this_computer": on(None), "machines": others}),
    }
}

/// Svaret på [`Request::Export`]: filerna som text och det som inte följde med.
pub fn export_reply(t: &Topology, format: ExportFormat) -> Response {
    let (files, skipped) = match format {
        ExportFormat::Containerlab => {
            let e = crate::clab::export(t);
            (vec![("lab.clab.yml", e.text)], e.skipped)
        }
        ExportFormat::Ansible => {
            let b = crate::ansible::export(t);
            let files = b.files().map(|(n, c)| (n, c.to_string())).to_vec();
            (files, b.skipped)
        }
    };
    let mut message = String::new();
    for (name, text) in &files {
        message.push_str(&format!("### {name}\n{text}\n"));
    }
    if !skipped.is_empty() {
        let skipped: Vec<_> = skipped.iter().map(|s| crate::i18n::trl(s)).collect();
        message.push_str(&format!(
            "{}\n{}\n",
            crate::i18n::tr("Följde inte med:"),
            skipped.join("\n")
        ));
    }
    Response {
        ok: true,
        message,
        data: serde_json::json!({ "skipped": skipped }),
    }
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
/// Ett VLAN-namn: 1-32 tecken utan mellanslag och citattecken.
pub(crate) fn vlan_name_ok(s: &str) -> bool {
    (1..=32).contains(&s.chars().count())
        && s.chars()
            .all(|c| !c.is_whitespace() && !c.is_control() && c != '"')
}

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
        Edit::SetCluster {
            cluster,
            version,
            pod_cidr,
            service_cidr,
            token,
            failover_seconds,
            apps,
        } => {
            if !crate::k8s::valid_name(cluster) {
                bail!("Klusternamnet får bara ha små bokstäver, siffror och -.");
            }
            if let Some(v) = version
                && !v.is_empty()
                && !crate::k8s::VERSIONS.iter().any(|x| x.name == v)
            {
                bail!("Okänd version \"{v}\".");
            }
            if let Some(t) = token
                && !t.is_empty()
                && !crate::k8s::token_ok(t)
            {
                bail!("Token får bara ha bokstäver, siffror och _ . : -.");
            }
            if let Some(a) = apps
                && let Some(bad) = a.iter().find(|a| !crate::k8s::app_ok(a))
            {
                bail!(
                    "Appen \"{}\" är ogiltig (namn, avbild, repliker, port eller NodePort).",
                    bad.name
                );
            }
            let c = crate::k8s::cluster_mut(t, cluster);
            if let Some(v) = version {
                c.version = v.clone();
            }
            if let Some(v) = pod_cidr {
                c.pod_cidr = v.trim().to_string();
            }
            if let Some(v) = service_cidr {
                c.service_cidr = v.trim().to_string();
            }
            if let Some(v) = token {
                c.token = v.clone();
            }
            if let Some(v) = failover_seconds {
                c.failover_seconds = *v;
            }
            if let Some(a) = apps {
                c.apps = a.clone();
            }
            Ok(format!("Ändrade Kubernetes-klustret \"{cluster}\"."))
        }
        Edit::SetSdwan { sdwan } => set_sdwan(t, sdwan.as_ref()),
        Edit::SetTest {
            id,
            name,
            check,
            enabled,
        } => set_test(t, *id, name.as_deref(), check.as_ref(), *enabled),
        Edit::RemoveTest { id } => {
            let before = t.tests.len();
            t.tests.retain(|x| x.id != *id);
            if t.tests.len() == before {
                bail!("Det finns inget test med numret {id}.");
            }
            Ok(format!("Tog bort test {id}."))
        }
        Edit::SetPortals { device, portals } => {
            let id = find_node(t, device)?;
            let n = t
                .node_mut(id)
                .filter(|n| n.kind == NodeKind::Router && n.creates_netns());
            let Some(n) = n else {
                anyhow::bail!("Gästportalen gäller en router, inte {device}.");
            };
            if portals.len() > crate::gastportal::MAX_PORTALS {
                anyhow::bail!("Högst {} portaler per router.", crate::gastportal::MAX_PORTALS);
            }
            n.ns.forwarding |= !portals.is_empty();
            n.ns.portals = portals.clone();
            Ok(format!("{device} har {} gästportaler.", portals.len()))
        }
        Edit::RemoveDevice { name } => {
            let id = find_node(t, name)?;
            t.remove_node(id);
            Ok(format!("Tog bort \"{name}\" och dess kablar."))
        }
        Edit::AssignMachine { name, machine } => {
            let id = find_node(t, name)?;
            let target = match machine.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
                None => None,
                Some(m) => Some(t.machines.iter().find(|x| x.name == m).map(|x| x.id).ok_or_else(|| {
                    let names: Vec<&str> = t.machines.iter().map(|x| x.name.as_str()).collect();
                    anyhow!(
                        "Det finns ingen dator som heter \"{m}\". Finns: {}. Användaren lägger till datorer under Nät, Datorer.",
                        if names.is_empty() { "(inga)".to_string() } else { names.join(", ") }
                    )
                })?),
            };
            t.node_mut(id).unwrap().machine = target;
            Ok(match target {
                None => format!("\"{name}\" ligger på den här datorn."),
                Some(m) => format!("\"{name}\" ligger på {}.", crate::machines::name_of(t, m)),
            })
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
            crate::labbtest::rename(t, name, new_name);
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
                if kind.is_single_iface()
                    && t.node(id).is_some_and(|n| n.system().is_none())
                    && t.links_of(id).next().is_some()
                {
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
        Edit::SetCable {
            a,
            b,
            a_iface,
            delay_ms,
            jitter_ms,
            loss_percent,
            rate_kbit,
        } => {
            let ia = find_node(t, a)?;
            let ib = find_node(t, b)?;
            let want = a_iface.as_deref().map(str::trim);
            let ids: Vec<LinkId> = t
                .links
                .iter()
                .filter(|l| {
                    l.ends_for(ia)
                        .is_some_and(|(me, o)| o.node == ib && want.is_none_or(|w| me.iface.name == w))
                })
                .map(|l| l.id)
                .collect();
            if ids.is_empty() {
                bail!("Det finns ingen sådan kabel mellan \"{a}\" och \"{b}\".");
            }
            for (v, max, what) in [
                (delay_ms, netem::DELAY_MAX, "Fördröjningen (ms)"),
                (jitter_ms, netem::DELAY_MAX, "Jittret (ms)"),
                (rate_kbit, netem::RATE_MAX, "Bandbredden (kbit/s)"),
            ] {
                if v.is_some_and(|v| v > max) {
                    bail!("{what} får vara högst {max}.");
                }
            }
            let loss = match loss_percent {
                Some(p) if !(0.0..=100.0).contains(p) => {
                    bail!("Paketförlusten måste vara mellan 0 och 100 %.")
                }
                Some(p) => Some((p * 100.0).round() as u32),
                None => None,
            };
            let mut text = String::new();
            for id in &ids {
                let l = t.link_mut(*id).unwrap();
                let mut n = l.netem.unwrap_or_default();
                n.delay_ms = delay_ms.unwrap_or(n.delay_ms);
                n.jitter_ms = jitter_ms.unwrap_or(n.jitter_ms);
                n.loss_hundredths = loss.unwrap_or(n.loss_hundredths);
                n.rate_kbit = rate_kbit.unwrap_or(n.rate_kbit);
                l.netem = (!n.is_empty()).then_some(n);
                text = l.netem.map_or_else(|| "inga egenskaper".into(), |n| n.label());
            }
            Ok(format!("Kabeln mellan \"{a}\" och \"{b}\": {text}."))
        }
        Edit::SetMacsec {
            device,
            iface,
            enabled,
            ckn,
            cak,
            local_cak,
            encrypt,
            cipher,
            replay,
            window,
            key_chain,
            policy,
        } => {
            let id = find_node(t, device)?;
            let (link, _) = find_end(t, id, iface)?;
            let node = t.node(id).unwrap();
            let chain = match key_chain {
                Some(n) => Some(
                    node.mka
                        .chains
                        .iter()
                        .find(|c| &c.name == n)
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("\"{device}\" har ingen nyckelkedja \"{n}\"."))?,
                ),
                None => None,
            };
            let policy = match policy {
                Some(n) => Some(
                    node.mka
                        .policies
                        .iter()
                        .find(|p| &p.name == n)
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("\"{device}\" har ingen MKA-policy \"{n}\"."))?,
                ),
                None => None,
            };
            let l = t.link_mut(link).unwrap();
            let is_a = l.a.node == id;
            if *enabled == Some(false) {
                l.macsec = None;
                return Ok(format!("MACsec av på kabeln vid {device} {iface}."));
            }
            let mut m = l.macsec.clone().unwrap_or_default();
            if let Some(p) = policy {
                (m.cipher, m.encrypt, m.replay, m.window) = (p.cipher, p.encrypt, p.replay, p.window);
            }
            let mut local = local_cak.clone();
            if let Some(c) = chain {
                if c.cak.is_empty() || c.ckn.is_empty() {
                    bail!("Nyckelkedjan \"{}\" saknar nyckel.", c.name);
                }
                m.ckn = c.ckn;
                local = Some(c.cak);
            }
            if let Some(k) = ckn {
                let k = k.trim().to_ascii_lowercase();
                if !k.is_empty() && !crate::macsec::ckn_ok(&k) {
                    bail!("CKN ska vara 2 till 64 hexsiffror i par.");
                }
                m.ckn = k;
            }
            let key = |k: &str| -> anyhow::Result<String> {
                let k = k.trim().to_ascii_lowercase();
                if !k.is_empty() && !crate::macsec::cak_ok(&k) {
                    bail!("Nyckeln (CAK) ska vara 32 eller 64 hexsiffror.");
                }
                Ok(k)
            };
            if let Some(k) = cak {
                m.cak = key(k)?;
                m.cak_b.clear();
            }
            if let Some(k) = local {
                let k = key(&k)?;
                if is_a {
                    // Den andra änden behåller sin nyckel.
                    if m.cak_b.is_empty() && !m.cak.is_empty() {
                        m.cak_b = m.cak.clone();
                    }
                    m.cak = k;
                } else {
                    m.cak_b = k;
                }
                if m.cak_b == m.cak {
                    m.cak_b.clear();
                }
            }
            if let Some(c) = cipher {
                m.cipher = cipher_of(c)?;
            }
            m.encrypt = encrypt.unwrap_or(m.encrypt);
            m.replay = replay.unwrap_or(m.replay);
            m.window = window.unwrap_or(m.window);
            l.macsec = Some(m);
            let l = t.link(link).unwrap();
            if let Some(why) = crate::macsec::unsupported(t, l) {
                bail!("{why}");
            }
            Ok(format!("MACsec på kabeln vid {device} {iface}."))
        }
        Edit::SetKeyChain {
            device,
            name,
            ckn,
            cak,
            remove,
        } => {
            let id = find_node(t, device)?;
            let name = name.trim();
            if !crate::macsec::name_ok(name) {
                bail!("Nyckelkedjans namn får bara innehålla a-z, A-Z, 0-9 och _ . -");
            }
            let chains = &mut t.node_mut(id).unwrap().mka.chains;
            if *remove {
                chains.retain(|c| c.name != name);
                return Ok(format!("Nyckelkedjan {name} togs bort."));
            }
            let i = match chains.iter().position(|c| c.name == name) {
                Some(i) => i,
                None => {
                    chains.push(crate::macsec::KeyChain {
                        name: name.into(),
                        ..Default::default()
                    });
                    chains.len() - 1
                }
            };
            if let Some(k) = ckn {
                let k = k.trim().to_ascii_lowercase();
                if !k.is_empty() && !crate::macsec::ckn_ok(&k) {
                    bail!("CKN ska vara 2 till 64 hexsiffror i par.");
                }
                chains[i].ckn = k;
            }
            if let Some(k) = cak {
                let k = k.trim().to_ascii_lowercase();
                if !k.is_empty() && !crate::macsec::cak_ok(&k) {
                    bail!("Nyckeln (CAK) ska vara 32 eller 64 hexsiffror.");
                }
                chains[i].cak = k;
            }
            Ok(format!("Nyckelkedjan {name} på {device}."))
        }
        Edit::SetMkaPolicy {
            device,
            name,
            cipher,
            encrypt,
            replay,
            window,
            remove,
        } => {
            let id = find_node(t, device)?;
            let name = name.trim();
            if !crate::macsec::name_ok(name) {
                bail!("Policyns namn får bara innehålla a-z, A-Z, 0-9 och _ . -");
            }
            let cipher = cipher.as_deref().map(cipher_of).transpose()?;
            let policies = &mut t.node_mut(id).unwrap().mka.policies;
            if *remove {
                policies.retain(|p| p.name != name);
                return Ok(format!("MKA-policyn {name} togs bort."));
            }
            let i = match policies.iter().position(|p| p.name == name) {
                Some(i) => i,
                None => {
                    policies.push(crate::macsec::Policy {
                        name: name.into(),
                        ..Default::default()
                    });
                    policies.len() - 1
                }
            };
            let p = &mut policies[i];
            p.cipher = cipher.unwrap_or(p.cipher);
            p.encrypt = encrypt.unwrap_or(p.encrypt);
            p.replay = replay.unwrap_or(p.replay);
            p.window = window.unwrap_or(p.window);
            Ok(format!("MKA-policyn {name} på {device}."))
        }
        Edit::SetSvi {
            device,
            vlan,
            addrs,
            down,
            remove,
        } => {
            let id = find_node(t, device)?;
            if !(1..=4094).contains(vlan) {
                bail!("VLAN-id {vlan} är ogiltigt (1-4094).");
            }
            if !t.node(id).is_some_and(|n| n.kind.is_switch()) {
                bail!("{device} är inte en switch.");
            }
            if *remove {
                crate::l3switch::remove(t, id, *vlan).map_err(|e| anyhow!(e))?;
                return Ok(format!("Tog bort interface vlan {vlan} på {device}."));
            }
            for a in addrs.iter().flatten() {
                check_cidr(a)?;
            }
            if *down == Some(true) && *vlan == 1 {
                bail!("interface vlan 1 går inte att stänga av: VLAN 1 går otaggat på kabeln till routern.");
            }
            let router = crate::l3switch::ensure(t, id, *vlan).map_err(|e| anyhow!(e))?;
            let link = crate::l3switch::trunk(t, id).ok_or_else(|| anyhow!("Trunken saknas."))?;
            let l = t.link_mut(link).unwrap();
            let end = if l.a.node == router { &mut l.a } else { &mut l.b };
            if *vlan == 1 {
                if let Some(a) = addrs {
                    end.iface.addrs = a.clone();
                }
            } else if let Some(sub) = end.iface.vlans.iter_mut().find(|v| v.vid == *vlan) {
                if let Some(a) = addrs {
                    sub.addrs = a.clone();
                }
                if let Some(d) = down {
                    sub.down = *d;
                }
            }
            Ok(format!("Ändrade interface vlan {vlan} på {device}."))
        }
        Edit::SetSwitch {
            name,
            stp,
            rstp,
            mstp,
            qinq,
            priority,
            forward_delay,
            vlan_names,
        } => {
            let id = find_node(t, name)?;
            let n = t.node_mut(id).unwrap();
            if !n.kind.is_switch() {
                bail!("{name} är inte en switch.");
            }
            if let Some(names) = vlan_names {
                if let Some((v, x)) = names
                    .iter()
                    .find(|(v, x)| !(1..=4094).contains(v) || !vlan_name_ok(x))
                {
                    bail!("VLAN {v}: namnet \"{x}\" går inte att använda (1-32 tecken utan mellanslag).");
                }
                n.switch.vlan_names = names.iter().cloned().collect();
            }
            if priority.is_some_and(|p| p % crate::stp::PRIORITY_STEP != 0 || p > crate::stp::PRIORITY_MAX) {
                bail!("Bryggprioriteten måste vara 0-61440 i steg om 4096.");
            }
            if forward_delay.is_some_and(|d| d != 0 && !crate::stp::FORWARD_DELAY.contains(&d)) {
                bail!("Forward delay måste vara 4-30 sekunder (0 = standard).");
            }
            let s = &mut n.switch;
            let mut parts = Vec::new();
            if let Some(v) = *qinq {
                s.qinq = v;
                parts.push(if v {
                    "QinQ på".to_string()
                } else {
                    "QinQ av".into()
                });
            }
            if let Some(v) = *rstp {
                s.rstp = v;
                s.stp |= v;
                parts.push(if v { "RSTP".to_string() } else { "inte RSTP".into() });
            }
            if let Some(v) = *stp {
                s.stp = v;
                parts.push(if v { "STP på".to_string() } else { "STP av".into() });
            }
            if *rstp == Some(false) || *stp == Some(false) {
                s.mstp = None;
            }
            if let Some(m) = mstp {
                if m.region.is_empty() && m.instances.is_empty() {
                    s.mstp = None;
                    parts.push("MSTP av".to_string());
                } else {
                    if let Some(e) = m.errors().first() {
                        bail!("MSTP: {e}.");
                    }
                    (s.stp, s.rstp) = (true, true);
                    s.mstp = Some(m.clone());
                    parts.push(format!("MSTP, {} instanser", m.instances.len()));
                }
            }
            if let Some(p) = *priority {
                s.priority = Some(p);
                parts.push(format!("prioritet {p}"));
            }
            if let Some(d) = *forward_delay {
                s.forward_delay = (d > 0).then_some(d);
                parts.push(format!("forward delay {d} s"));
            }
            Ok(format!(
                "Ändrade {name}: {}.",
                if parts.is_empty() {
                    "inget".into()
                } else {
                    parts.join(", ")
                }
            ))
        }
        Edit::SetStaticRoutes { device, routes } => {
            let id = find_ns_node(t, device)?;
            for r in routes {
                if !r.vrf.is_empty() {
                    bail!("Rutter i en VRF sätts med set_device vrf_routes.");
                }
                check_cidr(&r.dest)?;
                let v6 = r.dest.contains(':');
                if !r.via.is_empty() {
                    let via: std::net::IpAddr = r
                        .via
                        .parse()
                        .map_err(|_| anyhow!("\"{}\" är ingen adress för nästa hopp.", r.via))?;
                    if via.is_ipv6() != v6 {
                        bail!("Målet och nästa hopp i {} har olika adressfamilj.", r.dest);
                    }
                } else if r.dev.is_empty() {
                    bail!("Rutten till {} saknar både nästa hopp och gränssnitt.", r.dest);
                }
                if !r.dev.is_empty() && !crate::frr::iface_name_ok(&r.dev) {
                    bail!("Gränssnittsnamnet \"{}\" är ogiltigt.", r.dev);
                }
            }
            let n = t.node_mut(id).unwrap();
            n.ns.routes.retain(|r| !r.vrf.is_empty());
            n.ns.routes.extend(routes.iter().cloned());
            Ok(format!("{} statiska rutter på {device}.", routes.len()))
        }
        Edit::SetSubInterface {
            device,
            iface,
            vid,
            addrs,
            vrf,
            remove,
        } => {
            let id = find_ns_node(t, device)?;
            if !(1..=4094).contains(vid) {
                bail!("VLAN-id {vid} är ogiltigt (1-4094).");
            }
            for a in addrs.iter().flatten() {
                check_cidr(a)?;
            }
            if let Some(v) = vrf
                && !v.is_empty()
                && !t.node(id).is_some_and(|n| crate::vrf::defined(n, v))
            {
                bail!("{device} har ingen VRF som heter \"{v}\".");
            }
            let (lid, is_a) = iface_end(t, id, iface)?;
            let l = t.link_mut(lid).unwrap();
            let ep = if is_a { &mut l.a } else { &mut l.b };
            let name = format!("{iface}.{vid}");
            if *remove {
                ep.iface.vlans.retain(|v| v.vid != *vid);
                return Ok(format!("Tog bort {name} på {device}."));
            }
            let i = ep
                .iface
                .vlans
                .iter()
                .position(|v| v.vid == *vid)
                .unwrap_or_else(|| {
                    ep.iface.vlans.push(crate::model::SubIface {
                        vid: *vid,
                        ..Default::default()
                    });
                    ep.iface.vlans.len() - 1
                });
            let sub = &mut ep.iface.vlans[i];
            if let Some(a) = addrs {
                sub.addrs = a.clone();
            }
            if let Some(v) = vrf {
                sub.vrf = v.clone();
            }
            Ok(format!("Ändrade {name} på {device}."))
        }
        Edit::SetNativeVlan { device, iface, vlan } => {
            let id = find_node(t, device)?;
            if *vlan > 4094 {
                bail!("VLAN-id {vlan} är ogiltigt (1-4094, 0 = inget).");
            }
            let (lid, is_a) = iface_end(t, id, iface)?;
            let l = t.link(lid).unwrap();
            let owner = if is_a { l.a.node } else { l.b.node };
            if !t.node(owner).is_some_and(|n| n.kind.is_switch()) {
                bail!("Otaggat VLAN sätts på en port i en switch.");
            }
            let l = t.link_mut(lid).unwrap();
            let ep = if is_a { &mut l.a } else { &mut l.b };
            ep.iface.native_vlan = (*vlan > 0).then_some(*vlan);
            Ok(format!("Otaggat VLAN på {device} {iface}: {vlan}."))
        }
        Edit::SetAcl {
            device,
            name,
            entries,
            ipv6: true,
            ..
        } => set_acl6(t, device, name, entries.as_deref()),
        Edit::SetAcl {
            device,
            name,
            extended,
            entries,
            ipv6: false,
        } => {
            let id = find_ns_node(t, device)?;
            let name = name.trim();
            if !crate::acl::name_ok(name) {
                bail!("\"{name}\" är inget giltigt namn på en access-lista (bokstäver, siffror, _ - .).");
            }
            let n = t.node_mut(id).ok_or_else(|| anyhow!("Enheten finns inte."))?;
            let at = n.ns.acls.iter().position(|a| a.name == name);
            let Some(lines) = entries else {
                let Some(at) = at else {
                    bail!("Det finns ingen access-lista som heter {name}.");
                };
                n.ns.acls.remove(at);
                return Ok(format!("access-listan {name} borttagen"));
            };
            let numbered = crate::acl::number_kind(name)
                .transpose()
                .map_err(anyhow::Error::msg)?;
            let extended = match (numbered, extended, at) {
                (Some(k), Some(e), _) if k != *e => {
                    bail!("Listnumret {name} är för en annan sorts lista (standard eller extended).")
                }
                (Some(k), _, _) => k,
                (None, Some(e), _) => *e,
                (None, None, Some(at)) => n.ns.acls[at].extended,
                (None, None, None) => bail!("Säg om access-listan {name} är standard eller extended."),
            };
            let mut list = crate::acl::Acl {
                name: name.to_string(),
                extended,
                entries: Vec::new(),
            };
            for line in lines.iter().filter(|l| !l.trim().is_empty()) {
                let entry =
                    crate::acl::parse_entry(line, extended).map_err(|e| anyhow!("{}: {e}", line.trim()))?;
                list.insert(entry).map_err(anyhow::Error::msg)?;
            }
            let rows = list.entries.len();
            match at {
                Some(at) => n.ns.acls[at] = list,
                None => n.ns.acls.push(list),
            }
            Ok(format!("access-listan {name} har {rows} rader"))
        }
        Edit::SetAccessGroup {
            device,
            iface,
            direction,
            acl,
            ipv6,
        } => {
            let id = find_ns_node(t, device)?;
            let out = match direction.as_str() {
                "in" => false,
                "out" => true,
                _ => bail!("Riktningen är in eller out."),
            };
            let (iface, acl) = (iface.trim(), acl.trim());
            if !crate::nat::iface_ok(iface) {
                bail!("Gränssnittsnamnet \"{iface}\" är ogiltigt.");
            }
            if !acl.is_empty() && !crate::acl::name_ok(acl) {
                bail!("\"{acl}\" är inget giltigt namn på en access-lista (bokstäver, siffror, _ - .).");
            }
            let n = t.node_mut(id).ok_or_else(|| anyhow!("Enheten finns inte."))?;
            let (binds, what) = if *ipv6 {
                (&mut n.ns.acl6_bind, "IPv6-access-listan")
            } else {
                (&mut n.ns.acl_bind, "access-listan")
            };
            binds.retain(|b| !(b.iface == iface && b.out == out));
            if acl.is_empty() {
                return Ok(format!("{what} {direction} på {iface} borttagen"));
            }
            binds.push(crate::acl::AclBind {
                iface: iface.to_string(),
                out,
                acl: acl.to_string(),
            });
            Ok(format!("{what} {acl} {direction} på {iface}"))
        }
        Edit::SetNatList { device, acl } => {
            let id = find_ns_node(t, device)?;
            let acl = acl.trim();
            if !acl.is_empty() && !crate::acl::name_ok(acl) {
                bail!("\"{acl}\" är inget giltigt namn på en access-lista (bokstäver, siffror, _ - .).");
            }
            let n = t.node_mut(id).ok_or_else(|| anyhow!("Enheten finns inte."))?;
            n.ns.nat_list = acl.to_string();
            Ok(match acl {
                "" => "NAT översätter allt".into(),
                _ => format!("NAT översätter det access-listan {acl} tillåter"),
            })
        }
        Edit::SetDhcp {
            device,
            servers,
            relay,
        } => {
            let id = find_ns_node(t, device)?;
            let v4 = |a: &str| {
                a.parse::<std::net::Ipv4Addr>()
                    .map_err(|_| anyhow!("\"{a}\" är ingen IPv4-adress."))
            };
            for s in servers.iter().flatten() {
                if !crate::frr::iface_name_ok(&s.iface) {
                    bail!("Gränssnittsnamnet \"{}\" är ogiltigt.", s.iface);
                }
                if v4(&s.pool_start)? > v4(&s.pool_end)? {
                    bail!("Poolens första adress ligger efter den sista.");
                }
                for a in s.dns.iter().chain(Some(&s.gateway).filter(|g| !g.is_empty())) {
                    v4(a)?;
                }
                if let Some(e) = s
                    .pxe
                    .as_ref()
                    .map(crate::pxe::errors)
                    .and_then(|e| e.into_iter().next())
                {
                    bail!(e);
                }
            }
            if let Some(r) = relay
                && !r.ifaces.is_empty()
            {
                v4(&r.server)?;
                if let Some(i) = r.ifaces.iter().find(|i| !crate::frr::iface_name_ok(i)) {
                    bail!("Gränssnittsnamnet \"{i}\" är ogiltigt.");
                }
            }
            let n = t.node_mut(id).unwrap();
            if let Some(s) = servers {
                n.ns.dhcp_servers = s.clone();
            }
            if let Some(r) = relay {
                n.ns.dhcp_relay = (!r.ifaces.is_empty()).then(|| r.clone());
            }
            Ok(format!("Ändrade DHCP på {device}."))
        }
        Edit::SetBond { a, b, mode } => {
            let (ia, ib) = (find_node(t, a)?, find_node(t, b)?);
            let mode = bond_mode(mode)?;
            let n = bond::set(t, ia, ib, mode)?;
            Ok(match mode {
                Some(m) => format!(
                    "{n} kablar mellan \"{a}\" och \"{b}\" är nu ett bond, {}.",
                    m.label()
                ),
                None => format!("Kablarna mellan \"{a}\" och \"{b}\" är inte längre ett bond."),
            })
        }
        Edit::SetMlag {
            device,
            switch_a,
            switch_b,
            mode,
        } => {
            let h = find_node(t, device)?;
            let (s1, s2) = (find_node(t, switch_a)?, find_node(t, switch_b)?);
            let mode = bond_mode(mode)?;
            let n = bond::set_dual(t, h, s1, s2, mode)?;
            Ok(match mode {
                Some(m) => format!(
                    "{n} kablar från \"{device}\" till \"{switch_a}\" och \"{switch_b}\" är nu en grupp mot två switchar, {}.",
                    m.label()
                ),
                None => format!(
                    "Kablarna från \"{device}\" till \"{switch_a}\" och \"{switch_b}\" är inte längre ett bond."
                ),
            })
        }
        Edit::SetInterface {
            device,
            iface,
            vrf,
            addrs,
            mtu,
            up,
            vlan,
            bridged,
            auto6,
            description,
            port_security,
            port_security_max_macs,
            port_security_allowed,
            port_security_sticky,
            port_security_action,
            dot1x,
            dot1x_identity,
            dot1x_password,
            mab,
            mab_wait,
            guest_vlan,
            fail_vlan,
            mac,
            wifi,
            wifi_password,
            wifi_ssid,
            wifi_user,
            stp_cost,
            stp_priority,
            voice_vlan,
            qos,
        } => {
            let id = find_node(t, device)?;
            // Trådlöst byter gränssnittets namn (wlanN respektive ethN).
            let mut iface = iface.clone();
            if let Some(on) = *wifi {
                let (lid, is_a) = find_end(t, id, &iface)?;
                let changed = crate::wifi::set_radio(t, lid, on);
                let link = t.link(lid).unwrap();
                if !changed && link.is_radio() != on {
                    bail!("Bara en länk mellan en dator eller router och en accesspunkt kan vara trådlös.");
                }
                let end = if is_a { &link.a } else { &link.b };
                iface = end.iface.name.clone();
            }
            if let Some(user) = wifi_user {
                let (lid, is_a) = find_end(t, id, &iface)?;
                let link = t.link_mut(lid).unwrap();
                let end = if is_a { &mut link.a } else { &mut link.b };
                let Some(login) = &mut end.iface.wifi else {
                    bail!("{device} {iface} är inte trådlöst.");
                };
                let user = user.trim();
                if !user.is_empty() && !crate::mail::account_ok(user) {
                    bail!("Användarnamnet får bara ha gemener, siffror och . _ -");
                }
                login.user = user.to_string();
            }
            if let Some(ssid) = wifi_ssid {
                let (lid, is_a) = find_end(t, id, &iface)?;
                let link = t.link_mut(lid).unwrap();
                let end = if is_a { &mut link.a } else { &mut link.b };
                let Some(login) = &mut end.iface.wifi else {
                    bail!("{device} {iface} är inte trådlöst.");
                };
                let ssid = ssid.trim();
                if !ssid.is_empty() && !crate::wifi::ssid_ok(ssid) {
                    bail!("SSID ska vara 1 till 32 byte utan citattecken och bakstreck.");
                }
                login.ssid = ssid.to_string();
            }
            // Efter nätvalet: det avgör vilka regler lösenordet har.
            if let Some(password) = wifi_password {
                let (lid, is_a) = find_end(t, id, &iface)?;
                let link = t.link(lid).unwrap();
                let end = if is_a { &link.a } else { &link.b };
                if end.iface.wifi.is_none() {
                    bail!("{device} {iface} är inte trådlöst.");
                }
                // I ett Enterprise-nät är det kontots lösenord, med RADIUS-serverns regler.
                let account = !shared_key_network(t, lid);
                let ok = if account {
                    crate::postgres::password_ok(password)
                } else {
                    crate::wifi::password_ok(password)
                };
                if !password.is_empty() && !ok {
                    bail!("Det trådlösa lösenordet ska vara 8 till 63 vanliga tecken.");
                }
                let link = t.link_mut(lid).unwrap();
                let end = if is_a { &mut link.a } else { &mut link.b };
                let Some(login) = &mut end.iface.wifi else {
                    bail!("{device} {iface} är inte trådlöst.");
                };
                login.password = password.clone();
            }
            let iface = &iface;
            // Ett bonds gränssnitt (`bond3`) har sina inställningar på den
            // första kabeln.
            let whole = bond::all_parts(t)
                .into_iter()
                .map(|x| x.1)
                .find(|p| p.node == id && bond::iface_name(t, id, p.primary()) == iface.trim());
            let (lid, is_a) = match &whole {
                Some(p) => (p.primary(), t.link(p.primary()).unwrap().a.node == id),
                None => find_end(t, id, iface)?,
            };
            let member_of = bond::part_of(t, lid, id);
            if let Some(g) = &member_of
                && g.primary() != lid
                && (addrs.is_some()
                    || mtu.is_some()
                    || vlan.is_some()
                    || qos.is_some()
                    || bridged.is_some()
                    || port_security.is_some()
                    || port_security_max_macs.is_some()
                    || port_security_allowed.is_some()
                    || port_security_sticky.is_some()
                    || port_security_action.is_some())
            {
                bail!(
                    "{device} {iface} ingår i ett bond. Ställ in det på bondet ({}); bara av och på gäller en enskild kabel.",
                    bond::iface_name(t, id, g.primary())
                );
            }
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
            if vlan.is_some() && !tkind.is_switch() {
                bail!(
                    "VLAN sätts på en port i en switch (typ Switch eller OvsSwitch), inte på {}.",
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
            if auto6.is_some_and(|a| !a.is_off())
                && !matches!(tkind, NodeKind::Pc | NodeKind::Router | NodeKind::Host)
            {
                bail!(
                    "SLAAC och DHCPv6 går bara att slå på på en dator, router eller värd, inte på {}.",
                    tkind.label()
                );
            }
            if (stp_cost.is_some() || stp_priority.is_some()) && !tkind.is_switch() {
                bail!("Portkostnad och portprioritet sätts på en port i en switch.");
            }
            if stp_cost.is_some_and(|c| c > 65535) {
                bail!("Portkostnaden måste vara 1-65535 (0 = standard).");
            }
            if stp_priority.is_some_and(|p| p % 16 != 0 || p > 240) {
                bail!("Portprioriteten måste vara 0-240 i steg om 16.");
            }
            if let Some(q) = qos
                && !q.is_empty()
            {
                if !crate::qos::applies(t.node(target_node).unwrap()) {
                    bail!(
                        "QoS sätts på ett gränssnitt i en router, dator, värd eller tjänst, inte på {}.",
                        tkind.label()
                    );
                }
                if let Some(p) = q.problems().first() {
                    bail!("QoS: {p}.");
                }
            }
            let ps_fields = port_security.is_some()
                || port_security_max_macs.is_some()
                || port_security_allowed.is_some()
                || port_security_sticky.is_some()
                || port_security_action.is_some();
            if ps_fields && !tkind.is_switch() {
                bail!(
                    "Port security sätts på en port i en switch (typ Switch eller OvsSwitch), inte på {}.",
                    tkind.label()
                );
            }
            if *port_security == Some(false)
                && (port_security_max_macs.is_some()
                    || port_security_allowed.is_some()
                    || port_security_sticky.is_some()
                    || port_security_action.is_some())
            {
                bail!(
                    "Port security kan inte slås av och ändra högsta antalet, adresserna, sticky \
                     eller åtgärden i samma ändring."
                );
            }
            if let Some(m) = port_security_max_macs
                && !(1..=4096).contains(m)
            {
                bail!("Högsta antalet MAC-adresser måste vara mellan 1 och 4096.");
            }
            let mut allowed = Vec::new();
            if let Some(list) = port_security_allowed {
                for a in list {
                    let Some(m) = mac_normalized(a) else {
                        bail!(
                            "MAC-adressen \"{}\" är ogiltig. Skriv den som aa:bb:cc:dd:ee:ff.",
                            a.trim()
                        );
                    };
                    if !allowed.contains(&m) {
                        allowed.push(m);
                    }
                }
            }
            if *dot1x == Some(true) && !tkind.is_switch() {
                bail!(
                    "802.1X sätts på en port i en switch (typ Switch eller OvsSwitch), inte på {}.",
                    tkind.label()
                );
            }
            if (dot1x_identity.is_some() || dot1x_password.is_some()) && tkind.is_switch() {
                bail!("802.1X-inloggningen sätts på datorns ände av kabeln, inte på switchen.");
            }
            if let Some(i) = dot1x_identity
                && !i.trim().is_empty()
                && !crate::mail::account_ok(i.trim())
            {
                bail!(
                    "\"{}\" är inget giltigt användarnamn (gemener, siffror och . _ -).",
                    i.trim()
                );
            }
            if let Some(p) = dot1x_password
                && !p.is_empty()
                && !crate::postgres::password_ok(p)
            {
                bail!("Lösenordet får inte innehålla styrtecken (högst 128 tecken).");
            }
            if (mab.is_some() || mab_wait.is_some() || guest_vlan.is_some() || fail_vlan.is_some())
                && !tkind.is_switch()
            {
                bail!("mab, guest_vlan, fail_vlan och mab_wait sätts på en port i en switch.");
            }
            if guest_vlan.is_some_and(|v| v > 4094) || fail_vlan.is_some_and(|v| v > 4094) {
                bail!("VLAN-id är ogiltigt (1-4094, 0 = inget).");
            }
            if mab_wait.is_some_and(|w| w > *crate::nac::WAIT_RANGE.end()) {
                bail!("mab_wait ska vara 0 till 600 sekunder.");
            }
            let fixed_mac = match mac.as_deref().map(str::trim) {
                None => None,
                Some("") => Some(String::new()),
                Some(a) => {
                    if tkind.is_switch() {
                        bail!("En fast MAC-adress sätts på datorns ände av kabeln.");
                    }
                    let Some(a) = mac_normalized(a) else {
                        bail!("MAC-adressen är ogiltig. Skriv den som aa:bb:cc:dd:ee:ff.");
                    };
                    Some(a)
                }
            };
            // Av och på för bondet självt gäller alla dess kablar.
            if let (Some(p), Some(u)) = (&whole, up) {
                for other in &p.links[1..] {
                    if let Some(l) = t.link_mut(*other) {
                        let ep = if l.a.node == id { &mut l.a } else { &mut l.b };
                        ep.iface.up = *u;
                    }
                }
            }
            if let Some(v) = vrf
                && !v.trim().is_empty()
                && !t.node(id).is_some_and(|n| crate::vrf::defined(n, v.trim()))
            {
                bail!(
                    "{device} har ingen VRF som heter \"{}\". Lägg till den med set_device vrfs först.",
                    v.trim()
                );
            }
            let l = t.link_mut(lid).unwrap();
            let ep = if is_a { &mut l.a } else { &mut l.b };
            if let Some(d) = description {
                ep.iface.description = d.chars().filter(|c| !c.is_control()).take(80).collect();
                parts.push("beskrivning".to_string());
            }
            if let Some(v) = vrf {
                ep.iface.vrf = v.trim().to_string();
                parts.push(if ep.iface.vrf.is_empty() {
                    "ingen VRF".into()
                } else {
                    format!("VRF {}", ep.iface.vrf)
                });
            }
            if let Some(on) = dot1x {
                ep.iface.dot1x = *on;
                parts.push(if *on {
                    "802.1X på".into()
                } else {
                    "802.1X av".into()
                });
            }
            if mab.is_some() || mab_wait.is_some() || guest_vlan.is_some() || fail_vlan.is_some() {
                let mut nac = ep.iface.nac.clone().unwrap_or_default();
                if let Some(on) = mab {
                    nac.mab = *on;
                    parts.push(if *on {
                        "MAC-inloggning på".into()
                    } else {
                        "MAC-inloggning av".into()
                    });
                }
                if let Some(w) = mab_wait {
                    nac.wait = (*w != 0).then_some(*w);
                    parts.push("väntetiden".into());
                }
                if let Some(v) = guest_vlan {
                    nac.guest_vlan = (*v != 0).then_some(*v);
                    parts.push("gäst-VLAN".into());
                }
                if let Some(v) = fail_vlan {
                    nac.fail_vlan = (*v != 0).then_some(*v);
                    parts.push("nekad-VLAN".into());
                }
                ep.iface.nac = (!nac.is_empty()).then_some(nac);
            }
            if let Some(a) = fixed_mac {
                ep.iface.mac = a;
                parts.push("MAC-adressen".into());
            }
            if let Some(i) = dot1x_identity {
                if i.trim().is_empty() {
                    ep.iface.eap = None;
                    parts.push("ingen 802.1X-inloggning".into());
                } else {
                    ep.iface.eap.get_or_insert_with(EapLogin::default).identity = i.trim().to_string();
                    parts.push(format!("802.1X-inloggning som {}", i.trim()));
                }
            }
            if let Some(p) = dot1x_password {
                let Some(e) = ep.iface.eap.as_mut() else {
                    bail!("Sätt dot1x_identity innan lösenordet.");
                };
                e.password = p.clone();
                parts.push("802.1X-lösenordet".into());
            }
            if let Some(a) = addrs {
                ep.iface.addrs = a.iter().map(|x| x.trim().to_string()).collect();
            }
            if let Some(m) = mtu {
                ep.iface.mtu = Some(*m);
            }
            if let Some(a) = auto6 {
                ep.iface.auto6 = *a;
                parts.push(format!("IPv6 automatiskt: {}", a.label()));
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
            if let Some(c) = *stp_cost {
                ep.iface.stp_cost = (c > 0).then_some(c);
                parts.push(format!("portkostnad {c}"));
            }
            if let Some(v) = *voice_vlan {
                if v > 0 && !(tkind.is_switch() && !matches!(ep.iface.vlan, VlanMode::Trunk(_)) && v <= 4094)
                {
                    bail!(
                        "voice_vlan gäller en accessport i en switch och ska vara 1 till 4094 (0 = inget)."
                    );
                }
                ep.iface.voice_vlan = (v > 0).then_some(v);
                parts.push(if v > 0 {
                    format!("röst-VLAN {v}")
                } else {
                    "inget röst-VLAN".into()
                });
            }
            if let Some(p) = *stp_priority {
                ep.iface.stp_priority = Some(p);
                parts.push(format!("portprioritet {p}"));
            }
            if let Some(q) = qos {
                ep.iface.qos = (!q.is_empty()).then(|| q.clone());
                parts.push(match q.classes.len() {
                    0 if q.is_empty() => "ingen QoS".into(),
                    n => format!("QoS med {n} klasser"),
                });
            }
            if *port_security == Some(false) {
                ep.iface.port_security = None;
                parts.push("port security av".into());
            } else if ps_fields {
                let ps = ep
                    .iface
                    .port_security
                    .get_or_insert_with(crate::model::PortSecurity::default);
                if *port_security == Some(true) {
                    parts.push("port security på".into());
                }
                if let Some(m) = port_security_max_macs {
                    ps.max_macs = *m;
                    parts.push(if *m == 1 {
                        "högst 1 MAC-adress".to_string()
                    } else {
                        format!("högst {m} MAC-adresser")
                    });
                }
                if port_security_allowed.is_some() {
                    ps.allowed = allowed;
                    parts.push("nya tillåtna adresser".into());
                }
                if let Some(s) = port_security_sticky {
                    ps.sticky = *s;
                    parts.push(if *s { "sticky".into() } else { "inte sticky".into() });
                }
                if let Some(a) = port_security_action {
                    ps.violation = *a;
                    parts.push(format!("vid överträdelse {}", a.label()));
                }
            }
            // Stäng aldrig av eller på IPv6 i tysthet; säg hur man gör.
            let wants_v6 =
                addrs.iter().flatten().any(|a| crate::model::is_v6(a)) || auto6.is_some_and(|a| !a.is_off());
            let v6_note = if wants_v6
                && t.node(target_node)
                    .is_some_and(|n| n.creates_netns() && n.ns.disable_ipv6)
            {
                " Obs: IPv6 är avstängt i enheten, så adressen används inte förrän du slår på det (set_device med ipv6: true).".to_string()
            } else {
                String::new()
            };
            Ok(format!(
                "Ändrade {device} {iface}: {}.{v6_note}",
                if parts.is_empty() {
                    "inget".into()
                } else {
                    parts.join(", ")
                }
            ))
        }
        Edit::SetDevice {
            name,
            vrfs,
            vrf_routing,
            vrf_routes,
            wan,
            policy,
            route_maps,
            ip_policy,
            domain_name,
            isis,
            evpn,
            bfd,
            mpls,
            srv6,
            srv6_off,
            pd_server,
            pd_client,
            lldp,
            pim,
            multicast,
            gateway,
            gateway6,
            ipv6,
            router_advertisements,
            forwarding,
            nft,
            nat_iface,
            firewall,
            nat66,
            nat64,
            service_dns64,
            forward_ports,
            firewall_zones,
            firewall_rules,
            vm_system,
            vm_image,
            vm_addrs,
            vm_gateway,
            vm_netboot,
            azure_vm,
            azure_addrs,
            azure_routes,
            azure_port,
            aws_instance,
            aws_addrs,
            aws_routes,
            aws_port,
            engine,
            image,
            command,
            container_name,
            existing,
            kubernetes,
            k8s_cluster,
            service_engine,
            service_port,
            service_page,
            service_zones,
            service_records,
            service_forwarders,
            service_listen,
            service_backends,
            service_algorithm,
            service_health_check,
            service_database,
            service_db_user,
            service_db_password,
            service_allowed_networks,
            service_blocked_domains,
            service_sql,
            service_mail_domain,
            service_realm,
            service_netbios,
            service_admin_password,
            service_ous,
            service_ad_realm,
            ad_realm,
            service_accounts,
            service_base_dn,
            service_groups,
            service_shares,
            service_radius_secret,
            service_mac_accounts,
            service_ring_group,
            phone_number,
            phone_name,
            phone_password,
            phone_pbx,
            service_roas,
            suggest_roas,
            iot_kind,
            iot_broker,
            iot_user,
            iot_password,
            iot_topic,
            iot_interval,
            zone,
            plc,
            hmi,
            modbus_filter,
            mqtt_anonymous,
            mqtt_acl,
            mqtt_rules,
            dot1x_address,
            dot1x_server,
            dot1x_secret,
            dot1x_vlan,
            mirrors,
            snooping,
            snooping_trusted,
            snooping_rate_limit,
            ra_guard,
            dhcp6_guard,
            service_ids_mode,
            service_ids_iface,
            service_ids_rules,
            service_vpn_mode,
            service_vpn_address,
            service_vpn_networks,
            service_vpn_gateway,
            ipsec_psk,
            ipsec_proposal,
            ipsec_auth,
            ipsec_cert,
            service_https,
            service_web_cert,
            service_dnssec_sign,
            service_dnssec_broken,
            service_dnssec_validate,
            ospf,
            ospf_router_id,
            ospf_ifaces,
            ospf_default_originate,
            ospf_hello,
            vrrp,
            eigrp,
            hsrp,
            pppoe,
            pppoe_server,
            gre,
            dmvpn,
            ap,
            bgp,
            bgp_asn,
            bgp_router_id,
            bgp_neighbors,
            bgp_networks,
            bgp_redistribute_connected,
            bgp_redistribute_ospf,
            bgp_rpki,
            bgp_rpki_servers,
            rip,
            rip_ifaces,
            rip_update,
            nameservers,
            ntp_servers,
            syslog_server,
            syslog_tcp,
            flow_export,
            ssh,
            service_zero_trust,
            service_tacacs,
            service_waf,
            service_dns_tls,
            dns_via,
            dns_policy,
            service_community,
            service_targets,
            service_siem_rules,
            metrics,
            metrics_probes,
            prometheus,
            grafana,
        } => {
            let id = find_node(t, name)?;
            let zero_trust = service_zero_trust
                .as_ref()
                .map(|s| crate::zerotrust::from_spec(t, s).map_err(anyhow::Error::msg))
                .transpose()?;
            if zero_trust.is_some() && !t.node(id).is_some_and(crate::model::Node::creates_netns) {
                anyhow::bail!("En åtkomstgateway kräver en dator, server eller router.");
            }
            let ssh = ssh
                .as_ref()
                .map(|s| ssh_settings(t.node(id).unwrap(), s))
                .transpose()?;
            let flow = flow_export
                .as_ref()
                .map(|s| flow_settings(t, id, s))
                .transpose()?;
            let measuring = metrics == &Some(true) || metrics_probes.is_some();
            if (measuring || prometheus.is_some()) && !t.node(id).unwrap().creates_netns() {
                bail!("Mätvärden och Prometheus gäller en nod med egen namnrymd.");
            }
            if let Some(list) = &metrics_probes {
                if metrics == &Some(false) {
                    bail!("metrics_probes kan inte anges när metrics stängs av.");
                }
                if list.len() > crate::matvarden::PROBES_MAX {
                    bail!("Högst {} prober per enhet.", crate::matvarden::PROBES_MAX);
                }
                if list
                    .iter()
                    .any(|p| p.target.trim().is_empty() || p.target.len() > 100)
                {
                    bail!("Varje prob behöver ett mål: en enhets namn eller en IPv4-adress.");
                }
            }
            if prometheus.is_some() && service_engine.is_some_and(|e| e != ServiceEngine::Prometheus) {
                bail!("prometheus gäller en Prometheus-tjänst, men service_engine är en annan.");
            }
            if grafana.is_some() && t.node(id).unwrap().kind != NodeKind::Container {
                bail!("grafana gäller en container.");
            }
            let ipsec_fields = ipsec_psk.is_some()
                || ipsec_proposal.is_some()
                || ipsec_auth.is_some()
                || ipsec_cert.is_some();
            let kind = t.node(id).unwrap().kind;
            // En domänkontrollant delar användare, grupper, utdelningar och
            // vidarebefordran med andra tjänster.
            let ad_service = match service_engine {
                Some(e) => e.kind() == ServiceKind::DomainController,
                None => {
                    t.node(id).and_then(|n| n.ns.services.first()).map(|s| s.kind)
                        == Some(ServiceKind::DomainController)
                }
            };
            let ad_fields = service_realm.is_some()
                || service_netbios.is_some()
                || service_admin_password.is_some()
                || service_ous.is_some()
                || (ad_service
                    && (service_accounts.is_some()
                        || service_groups.is_some()
                        || service_shares.is_some()
                        || service_forwarders.is_some()
                        || service_allowed_networks.is_some()));
            let dns_fields = service_zones.is_some()
                || service_records.is_some()
                || (service_forwarders.is_some() && !ad_service)
                || service_listen.is_some()
                || service_dns64.is_some();
            let vpn_fields = service_vpn_mode.is_some()
                || service_vpn_address.is_some()
                || service_vpn_networks.is_some()
                || service_vpn_gateway.is_some();
            // En webbrandvägg har också servrar bakom sig.
            let waf_target = service_waf.is_some()
                || t.node(id)
                    .and_then(|n| n.ns.services.first())
                    .is_some_and(crate::waf::is_waf);
            let balancer_fields = (service_backends.is_some() && !waf_target)
                || service_algorithm.is_some()
                || service_health_check.is_some();
            // `service_allowed_networks` gäller både databasservrar och
            // proxyservrar. Motorn eller den befintliga tjänsten avgör vilket,
            // och de blockerade domänerna hör alltid till proxyn.
            let existing_kind = t.node(id).and_then(|n| n.ns.services.first()).map(|s| s.kind);
            let proxy_engine = match service_engine {
                Some(e) => e.kind() == ServiceKind::Proxy,
                None => existing_kind == Some(ServiceKind::Proxy),
            };
            let proxy_fields =
                service_blocked_domains.is_some() || (service_allowed_networks.is_some() && proxy_engine);
            // Filserverns fält delar `service_accounts` och
            // `service_allowed_networks` med andra tjänster.
            let files_service = match service_engine {
                Some(e) => e.kind() == ServiceKind::Fileserver,
                None => existing_kind == Some(ServiceKind::Fileserver),
            };
            let files_fields = !ad_fields
                && (service_shares.is_some()
                    || service_ad_realm.is_some()
                    || (files_service && (service_accounts.is_some() || service_allowed_networks.is_some())));
            let radius_service = match service_engine {
                Some(e) => e.kind() == ServiceKind::Radius,
                None => existing_kind == Some(ServiceKind::Radius),
            };
            let radius_fields = service_radius_secret.is_some()
                || service_mac_accounts.is_some()
                || (radius_service && service_accounts.is_some());
            if let Some(list) = service_mac_accounts {
                if list.len() > crate::nac::MAX_MAC_ACCOUNTS {
                    bail!("Högst {} MAC-adresser.", crate::nac::MAX_MAC_ACCOUNTS);
                }
                if list.iter().any(|m| {
                    mac_normalized(&m.mac).is_none() || m.vlan.is_some_and(|v| !crate::nac::vlan_ok(v))
                }) {
                    bail!("En MAC-adress skrivs aa:bb:cc:dd:ee:ff och VLAN är 1-4094.");
                }
            }
            let rpki_fields = service_roas.is_some() || *suggest_roas == Some(true);
            // Utan engine gör ROA-fälten den första tjänsten till en RPKI-server.
            let suggested_roas = if *suggest_roas == Some(true) {
                crate::rpki::suggest(t).0
            } else {
                Vec::new()
            };
            let switch_fields = dot1x_address.is_some()
                || dot1x_server.is_some()
                || dot1x_secret.is_some()
                || dot1x_vlan.is_some();
            if mirrors.is_some() && !kind.is_switch() {
                bail!(
                    "mirrors gäller en switch (typ Switch eller OvsSwitch), inte {}.",
                    kind.label()
                );
            }
            let snoop_fields = snooping.is_some()
                || snooping_trusted.is_some()
                || snooping_rate_limit.is_some()
                || ra_guard.is_some()
                || dhcp6_guard.is_some();
            if snoop_fields && !kind.is_switch() {
                bail!(
                    "snooping gäller en switch (typ Switch eller OvsSwitch), inte {}.",
                    kind.label()
                );
            }
            // Utan angivna portar föreslås de mot DHCP-servern.
            let suggested = if snoop_fields {
                crate::snoop::suggest(t, id)
            } else {
                Vec::new()
            };
            // En tidsserver har också tillåtna nät.
            let ntp_nets = service_allowed_networks.is_some()
                && match service_engine {
                    Some(e) => e.kind() == ServiceKind::Ntp,
                    None => existing_kind == Some(ServiceKind::Ntp),
                };
            let ids_fields =
                service_ids_mode.is_some() || service_ids_iface.is_some() || service_ids_rules.is_some();
            let db_fields = service_database.is_some()
                || service_db_user.is_some()
                || service_db_password.is_some()
                || (service_allowed_networks.is_some()
                    && !proxy_fields
                    && !files_fields
                    && !ad_fields
                    && !ntp_nets)
                || service_sql.is_some();
            // `service_accounts` gäller både e-post och katalog: motorn eller den
            // befintliga tjänsten avgör vilket.
            let ldap_service = match service_engine {
                Some(e) => e.kind() == ServiceKind::Ldap,
                None => existing_kind == Some(ServiceKind::Ldap),
            };
            let ldap_fields = !ad_fields
                && (service_base_dn.is_some()
                    || service_groups.is_some()
                    || (service_accounts.is_some() && ldap_service));
            let mqtt_service = mqtt_anonymous.is_some()
                || mqtt_acl.is_some()
                || mqtt_rules.is_some()
                || match service_engine {
                    Some(e) => e.kind() == ServiceKind::Mqtt,
                    None => existing_kind == Some(ServiceKind::Mqtt),
                };
            let mail_fields = service_mail_domain.is_some()
                || (service_accounts.is_some()
                    && !ad_fields
                    && !ldap_fields
                    && !files_fields
                    && !radius_fields
                    && !mqtt_service);
            if (engine.is_some()
                || image.is_some()
                || command.is_some()
                || container_name.is_some()
                || existing.is_some())
                && kind != NodeKind::Container
            {
                bail!(
                    "engine, image, command, container_name och existing gäller bara en container, inte {}.",
                    kind.label()
                );
            }
            if let Some(c) = container_name
                && !c.trim().is_empty()
                && !crate::container::valid_name(c.trim())
            {
                bail!("Containernamnet \"{c}\" får bara ha bokstäver, siffror, _, . och -.");
            }
            if let Some(i) = image
                && !i.trim().is_empty()
                && !crate::container::valid_image(i.trim())
            {
                bail!("Avbilden \"{i}\" är inget giltigt avbildsnamn (t.ex. alpine:latest).");
            }
            if (gateway.is_some()
                || gateway6.is_some()
                || ipv6.is_some()
                || router_advertisements.is_some()
                || forwarding.is_some()
                || nft.is_some()
                || nat_iface.is_some()
                || firewall.is_some()
                || nat66.is_some()
                || nat64.is_some()
                || forward_ports.is_some()
                || firewall_zones.is_some()
                || firewall_rules.is_some())
                && !kind.has_netns()
            {
                bail!(
                    "Gateway, IPv6, vidarebefordran, brandvägg, WAN-gränssnitt, \
                     portvidarebefordran och brandväggens zoner och regler gäller Pc, Router och \
                     Host, inte {}.",
                    kind.label()
                );
            }
            if (service_engine.is_some()
                || service_port.is_some()
                || service_page.is_some()
                || service_https.is_some()
                || service_web_cert.is_some()
                || service_dnssec_sign.is_some()
                || service_dnssec_broken.is_some()
                || service_dnssec_validate.is_some()
                || dns_fields
                || balancer_fields
                || db_fields
                || proxy_fields
                || ids_fields
                || vpn_fields
                || ipsec_fields
                || mail_fields
                || ldap_fields
                || files_fields
                || ad_fields
                || radius_fields)
                && !t.node(id).unwrap().creates_netns()
            {
                bail!(
                    "service_engine, service_port, service_page, service_https, service_web_cert, DNS-fälten, \
                     lastbalanserarfälten, databasfälten, proxyns fält, IDS/IPS-fälten, VPN-fälten, IPsec-fälten, e-postfälten, katalogfälten, filserverns och RADIUS-serverns fält gäller en \
                     dator, router eller värd med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            if ad_fields {
                if let Some(e) = service_engine
                    && e.kind() != ServiceKind::DomainController
                {
                    bail!(
                        "Domänens fält gäller en domänkontrollant, men service_engine är {}.",
                        e.label()
                    );
                }
                if dns_fields
                    || balancer_fields
                    || db_fields
                    || proxy_fields
                    || ids_fields
                    || vpn_fields
                    || ipsec_fields
                {
                    bail!("Domänens fält kan inte sättas i samma ändring som en annan tjänsts fält.");
                }
                check_domain(
                    service_realm.as_deref(),
                    service_netbios.as_deref(),
                    service_admin_password.as_deref(),
                    service_accounts.as_deref(),
                    service_groups.as_deref(),
                    service_ous.as_deref(),
                    service_shares.as_deref(),
                )?;
            }
            for r in [service_ad_realm, ad_realm].into_iter().flatten() {
                let r = r.trim().to_ascii_lowercase();
                if !r.is_empty() && !crate::ad::realm_ok(&r) {
                    bail!("\"{r}\" är inget giltigt domännamn (t.ex. labb.test).");
                }
            }
            if ad_realm.is_some() && !t.node(id).unwrap().creates_netns() {
                bail!("ad_realm gäller en nod med egen namnrymd.");
            }
            if mail_fields {
                if let Some(e) = service_engine
                    && e.kind() != ServiceKind::Mail
                {
                    bail!(
                        "service_mail_domain och service_accounts gäller en e-postserver, men \
                         service_engine är {}.",
                        e.label()
                    );
                }
                if dns_fields
                    || balancer_fields
                    || db_fields
                    || proxy_fields
                    || ids_fields
                    || vpn_fields
                    || ipsec_fields
                {
                    bail!(
                        "E-postfälten kan inte sättas i samma ändring som fälten för en annan \
                         tjänst, eftersom en tjänst bara är ett slags tjänst."
                    );
                }
                if let Some(d) = &service_mail_domain
                    && !d.trim().is_empty()
                    && !crate::mail::domain_ok(&d.trim().to_ascii_lowercase())
                {
                    bail!("\"{}\" är ingen giltig e-postdomän (t.ex. norr.lab).", d.trim());
                }
                if let Some(accounts) = &service_accounts {
                    check_accounts(accounts)?;
                }
            }
            if ldap_fields {
                if let Some(e) = service_engine
                    && e.kind() != ServiceKind::Ldap
                {
                    bail!(
                        "service_base_dn och service_groups gäller en katalogserver, men \
                         service_engine är {}.",
                        e.label()
                    );
                }
                if mail_fields
                    || dns_fields
                    || balancer_fields
                    || db_fields
                    || proxy_fields
                    || ids_fields
                    || vpn_fields
                    || ipsec_fields
                {
                    bail!(
                        "Katalogfälten kan inte sättas i samma ändring som fälten för en annan \
                         tjänst, eftersom en tjänst bara är ett slags tjänst."
                    );
                }
                if let Some(d) = &service_base_dn
                    && !d.trim().is_empty()
                    && !crate::ldap::base_dn_ok(d.trim())
                {
                    bail!(
                        "\"{}\" är inget giltigt bas-DN (t.ex. dc=skolan,dc=lab).",
                        d.trim()
                    );
                }
                if let Some(accounts) = &service_accounts {
                    check_accounts(accounts)?;
                }
                if let Some(groups) = &service_groups {
                    if groups.len() > crate::ldap::MAX_GROUPS {
                        bail!("Högst {} grupper.", crate::ldap::MAX_GROUPS);
                    }
                    if let Some(g) = groups.iter().find(|g| !crate::mail::account_ok(g.name.trim())) {
                        bail!(
                            "\"{}\" är inget giltigt gruppnamn (gemener, siffror och . _ -).",
                            g.name.trim()
                        );
                    }
                }
            }
            if switch_fields {
                if !kind.is_switch() {
                    bail!(
                        "dot1x-fälten gäller en switch (typ Switch eller OvsSwitch), inte {}.",
                        kind.label()
                    );
                }
                if let Some(a) = dot1x_address
                    && !a.trim().is_empty()
                    && crate::dot1x::address(a).is_none()
                {
                    bail!(
                        "\"{}\" är ingen managementadress (t.ex. 10.0.0.250/24).",
                        a.trim()
                    );
                }
                if let Some(a) = dot1x_server
                    && !a.trim().is_empty()
                    && a.trim().parse::<std::net::Ipv4Addr>().is_err()
                {
                    bail!("RADIUS-serverns adress \"{}\" är ingen IPv4-adress.", a.trim());
                }
                if dot1x_vlan.is_some_and(|v| v > 4094) {
                    bail!("VLAN-id är ogiltigt (1-4094, 0 = inget).");
                }
            }
            for secret in [service_radius_secret, dot1x_secret].into_iter().flatten() {
                if !secret.trim().is_empty() && !crate::radius::secret_ok(secret.trim()) {
                    bail!("Den delade hemligheten får bara ha bokstäver, siffror och . _ - (högst 64).");
                }
            }
            if rpki_fields && service_engine.is_some_and(|e| e.kind() != ServiceKind::Rpki) {
                bail!("service_roas gäller en RPKI-server (service_engine stayrtr).");
            }
            for r in service_roas.iter().flatten() {
                if crate::rpki::parsed(r).is_none() {
                    bail!(
                        "ROA:n \"{}\" behöver ett nät (t.ex. 10.1.0.0/24), ett AS-nummer från 1 och en maxlängd som inte är kortare än nätets.",
                        r.prefix.trim()
                    );
                }
            }
            if radius_fields {
                if let Some(e) = service_engine
                    && e.kind() != ServiceKind::Radius
                {
                    bail!(
                        "service_radius_secret gäller en RADIUS-server, men service_engine är {}.",
                        e.label()
                    );
                }
                if files_fields
                    || ldap_fields
                    || mail_fields
                    || dns_fields
                    || balancer_fields
                    || db_fields
                    || proxy_fields
                    || ids_fields
                    || vpn_fields
                    || ipsec_fields
                {
                    bail!(
                        "RADIUS-fälten kan inte sättas i samma ändring som fälten för en annan \
                         tjänst, eftersom en tjänst bara är ett slags tjänst."
                    );
                }
                if let Some(accounts) = &service_accounts {
                    check_accounts(accounts)?;
                }
            }
            if files_fields {
                if let Some(e) = service_engine
                    && e.kind() != ServiceKind::Fileserver
                {
                    bail!(
                        "service_shares gäller en filserver, men service_engine är {}.",
                        e.label()
                    );
                }
                if ldap_fields
                    || mail_fields
                    || dns_fields
                    || balancer_fields
                    || db_fields
                    || proxy_fields
                    || ids_fields
                    || vpn_fields
                    || ipsec_fields
                {
                    bail!(
                        "Filserverns fält kan inte sättas i samma ändring som fälten för en annan \
                         tjänst, eftersom en tjänst bara är ett slags tjänst."
                    );
                }
                if let Some(accounts) = &service_accounts {
                    check_accounts(accounts)?;
                }
                if let Some(shares) = &service_shares {
                    if shares.len() > crate::fileserver::MAX_SHARES {
                        bail!("Högst {} utdelningar.", crate::fileserver::MAX_SHARES);
                    }
                    if let Some(sh) = shares
                        .iter()
                        .find(|sh| !crate::fileserver::share_ok(sh.name.trim()))
                    {
                        bail!(
                            "\"{}\" är inget giltigt utdelningsnamn (gemener, siffror, - och _).",
                            sh.name.trim()
                        );
                    }
                }
            }
            if ipsec_fields {
                if let Some(e) = service_engine
                    && *e != ServiceEngine::Strongswan
                {
                    bail!(
                        "ipsec_psk och ipsec_proposal gäller en IPsec-gateway, men \
                         service_engine är {}.",
                        e.label()
                    );
                }
                if dns_fields || balancer_fields || db_fields || proxy_fields || ids_fields {
                    bail!(
                        "IPsec-fälten kan inte sättas i samma ändring som DNS-, lastbalanserar-, \
                         databas-, proxy- eller IDS/IPS-fälten, eftersom en tjänst bara är ett slags tjänst."
                    );
                }
                if let Some(k) = &ipsec_psk
                    && !k.trim().is_empty()
                    && !crate::ipsec::psk_ok(k.trim())
                {
                    bail!(
                        "Den förhandsdelade nyckeln måste vara 8-64 tecken: bokstäver, siffror, punkt, \
                         understreck och bindestreck (tom = en slumpmässig nyckel)."
                    );
                }
                if let Some(p) = &ipsec_proposal
                    && !p.trim().is_empty()
                    && !crate::ipsec::proposal_ok(p)
                {
                    bail!(
                        "Krypteringsförslaget \"{}\" är inte välformat (gemener, siffror, - och , t.ex. \
                         {}).",
                        p.trim(),
                        crate::ipsec::DEFAULT_PROPOSAL
                    );
                }
            }
            if ids_fields {
                if let Some(e) = service_engine
                    && e.kind() != ServiceKind::Ids
                {
                    bail!(
                        "service_ids_mode, service_ids_iface och service_ids_rules gäller en \
                         IDS/IPS-tjänst, men service_engine är {}.",
                        e.label()
                    );
                }
                if dns_fields || balancer_fields || db_fields || proxy_fields {
                    bail!(
                        "IDS/IPS-fälten kan inte sättas i samma ändring som DNS-, lastbalanserar-, \
                         databas- eller proxyfälten, eftersom en tjänst bara är ett slags tjänst."
                    );
                }
                if let Some(i) = service_ids_iface.as_deref()
                    && !i.trim().is_empty()
                    && !crate::ids::iface_ok(i.trim())
                {
                    bail!(
                        "Gränssnittet \"{}\" är inget giltigt gränssnittsnamn (t.ex. eth0).",
                        i.trim()
                    );
                }
                if let Some(rules) = &service_ids_rules {
                    for r in rules {
                        if !crate::ids::name_ok(&r.name) {
                            bail!(
                                "Regelnamnet \"{}\" måste vara 1 till 60 tecken, bara vanliga tecken \
                                 utan \" ; \\ och |.",
                                r.name.trim()
                            );
                        }
                        if !crate::ids::pattern_ok(&r.pattern) {
                            bail!(
                                "Regeltexten \"{}\" får vara högst 60 tecken, bara vanliga tecken \
                                 utan \" ; \\ och |.",
                                r.pattern
                            );
                        }
                    }
                }
            }
            let ospf_fields = ospf_router_id.is_some()
                || ospf_ifaces.is_some()
                || ospf_default_originate.is_some()
                || ospf_hello.is_some();
            if (ospf.is_some() || ospf_fields) && !t.node(id).unwrap().creates_netns() {
                bail!(
                    "OSPF gäller en dator, router eller värd med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            let ospf_defaults = crate::frr::defaults(t, t.node(id).unwrap());
            if *ospf == Some(false) && ospf_fields {
                bail!("ospf = false stänger av OSPF och kan inte kombineras med andra ospf-fält.");
            }
            if let Some(r) = ospf_router_id
                && !r.trim().is_empty()
                && r.trim().parse::<std::net::Ipv4Addr>().is_err()
            {
                bail!("Router-id \"{}\" är ingen IPv4-adress, t.ex. 1.1.1.1.", r.trim());
            }
            for i in ospf_ifaces.iter().flatten() {
                if !crate::frr::iface_name_ok(i.iface.trim()) {
                    bail!(
                        "\"{}\" är inget giltigt gränssnittsnamn (t.ex. eth0).",
                        i.iface.trim()
                    );
                }
                if crate::frr::area_of(&i.area).is_none() {
                    bail!(
                        "Arean \"{}\" går inte att tolka (t.ex. 0 eller 0.0.0.1).",
                        i.area.trim()
                    );
                }
            }
            if let Some(e) = eigrp.as_ref().filter(|e| e.asn != 0) {
                if !t.node(id).unwrap().creates_netns() {
                    bail!(
                        "EIGRP gäller en dator, router eller värd med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                if let Err(e) = crate::eigrp::check(e) {
                    bail!("{e}");
                }
            }
            if let Some(list) = &hsrp {
                if !list.is_empty() && !t.node(id).unwrap().creates_netns() {
                    bail!(
                        "HSRP gäller en dator, router eller värd med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                if list.len() > crate::hsrp::MAX_GROUPS {
                    bail!("För många HSRP-grupper.");
                }
                for g in list {
                    if let Err(e) = crate::hsrp::check(g) {
                        bail!("{e}");
                    }
                }
            }
            if let Some(list) = &vrrp {
                if !list.is_empty() && !t.node(id).unwrap().creates_netns() {
                    bail!(
                        "VRRP gäller en dator, router eller värd med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                for v in list {
                    if let Err(e) = crate::vrrp::check(v) {
                        bail!("{e}");
                    }
                }
            }
            let dials = pppoe.as_ref().is_some_and(|c| !c.iface.trim().is_empty());
            let serves = pppoe_server.as_ref().is_some_and(|s| !s.iface.trim().is_empty());
            if (dials || serves) && !t.node(id).unwrap().creates_netns() {
                bail!(
                    "PPPoE gäller en dator, router eller värd med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            if let Some(c) = pppoe.as_ref().filter(|_| dials)
                && (!crate::mail::account_ok(c.username.trim()) || !crate::pppoe::password_ok(&c.password))
            {
                bail!("PPPoE-uppringningens användarnamn eller lösenord går inte att använda.");
            }
            if let Some(list) = gre.as_ref().filter(|l| !l.is_empty()) {
                if !crate::gre::capable(t.node(id).unwrap()) {
                    bail!(
                        "Tunnlar gäller en router, värd eller dator med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                if let Some(g) = list.iter().find(|g| !crate::gre::name_ok(g.name.trim())) {
                    bail!("Tunnelnamnet \"{}\" går inte att använda.", g.name.trim());
                }
                if list
                    .iter()
                    .any(|g| !g.address6.is_empty() && crate::gre::parse_cidr6(&g.address6).is_none())
                {
                    bail!("En tunnels address6 ska vara en IPv6-adress med prefix, t.ex. fd00:ff::1/64.");
                }
                if list.iter().any(|g| g.ipsec && !crate::ipsec::psk_ok(&g.psk)) {
                    bail!("IPsec kräver en förhandsdelad nyckel med 8-64 tecken (a-z, 0-9, . _ -).");
                }
            }
            if let Some(d) = dmvpn.as_ref().filter(|d| !d.tunnel.trim().is_empty()) {
                if !crate::gre::capable(t.node(id).unwrap()) {
                    bail!(
                        "DMVPN gäller en router, värd eller dator med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                if !crate::gre::name_ok(d.tunnel.trim()) {
                    bail!("Tunnelnamnet \"{}\" går inte att använda.", d.tunnel.trim());
                }
                if !d.address6.is_empty() && crate::gre::parse_cidr6(&d.address6).is_none() {
                    bail!("En tunnels address6 ska vara en IPv6-adress med prefix, t.ex. fd00:ff::1/64.");
                }
                if !crate::dmvpn::password_ok(&d.password) {
                    bail!("NHRP-lösenordet får ha högst 8 tecken (a-z, 0-9, . _ -).");
                }
                if d.ipsec && !crate::ipsec::psk_ok(&d.psk) {
                    bail!("IPsec kräver en förhandsdelad nyckel med 8-64 tecken (a-z, 0-9, . _ -).");
                }
            }
            if let Some(a) = ap.as_ref().filter(|a| !a.ssid.trim().is_empty()) {
                if kind != NodeKind::Host || !t.node(id).unwrap().creates_netns() {
                    bail!(
                        "En accesspunkt är en värd med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                if !crate::wifi::CHANNELS.contains(&a.channel)
                    || a.extra.len() >= crate::wifi::MAX_SSIDS
                    || crate::wifi_roam::duplicate_ssid(a)
                    || a.nets().iter().any(|x| {
                        !crate::wifi::ssid_ok(x.ssid.trim())
                            || (!x.password.is_empty() && !crate::wifi::password_ok(x.password))
                            || x.vlan.is_some_and(|v| !(1..=4094).contains(&v))
                    })
                {
                    bail!(
                        "Accesspunktens SSID, kanal, lösenord (8 till 63 tecken) eller VLAN går inte att använda."
                    );
                }
                if let Some(r) = &a.radius
                    && ((!r.address.is_empty() && crate::dot1x::address(&r.address).is_none())
                        || (!r.server.is_empty() && r.server.parse::<std::net::Ipv4Addr>().is_err())
                        || (!r.secret.is_empty() && !crate::radius::secret_ok(&r.secret)))
                {
                    bail!(
                        "RADIUS behöver accesspunktens adress (t.ex. 10.0.0.251/24), serverns \
                         IPv4-adress och en hemlighet med bara bokstäver, siffror och . _ -"
                    );
                }
            }
            let bgp_fields = bgp_asn.is_some()
                || bgp_router_id.is_some()
                || bgp_neighbors.is_some()
                || bgp_networks.is_some()
                || bgp_redistribute_connected.is_some()
                || bgp_redistribute_ospf.is_some()
                || bgp_rpki.is_some()
                || bgp_rpki_servers.is_some();
            let rip_fields = rip_ifaces.is_some() || rip_update.is_some();
            if (bgp.is_some() || bgp_fields || rip.is_some() || rip_fields)
                && !t.node(id).unwrap().creates_netns()
            {
                bail!(
                    "BGP och RIP gäller en dator, router eller värd med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            let rip_defaults = crate::frr::rip_defaults(t, t.node(id).unwrap());
            if *bgp == Some(false) && bgp_fields {
                bail!("bgp = false stänger av BGP och kan inte kombineras med andra bgp-fält.");
            }
            if *rip == Some(false) && rip_fields {
                bail!("rip = false stänger av RIP och kan inte kombineras med andra rip-fält.");
            }
            if *bgp_asn == Some(0) {
                bail!("AS-numret måste vara 1 eller större.");
            }
            if let Some(r) = bgp_router_id
                && !r.trim().is_empty()
                && r.trim().parse::<std::net::Ipv4Addr>().is_err()
            {
                bail!("Router-id \"{}\" är ingen IPv4-adress, t.ex. 1.1.1.1.", r.trim());
            }
            for x in bgp_neighbors.iter().flatten() {
                if crate::frr::bgp_address(&x.address).is_none() || x.remote_as == 0 {
                    bail!(
                        "BGP-grannen \"{}\" behöver en IPv4- eller IPv6-adress (inte länklokal) och ett AS-nummer från 1.",
                        x.address.trim()
                    );
                }
                if let Some(e) = crate::bgppol::problems(x).first() {
                    bail!("BGP-grannen {}: {e}.", x.address.trim());
                }
            }
            for net in bgp_networks.iter().flatten() {
                if crate::frr::prefix_of(net).is_none() && crate::frr::prefix6_of(net).is_none() {
                    bail!(
                        "Nätet \"{}\" går inte att tolka (t.ex. 10.1.0.0/24 eller fd00:1::/64).",
                        net.trim()
                    );
                }
            }
            check_vrf_edit(
                t.node(id).unwrap(),
                vrfs.as_deref(),
                vrf_routing.as_deref(),
                vrf_routes.as_deref(),
            )?;
            if (wan.is_some() || policy.is_some()) && !t.node(id).unwrap().creates_netns() {
                bail!(
                    "wan och policy gäller en dator, router eller värd med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            if isis.is_some() && !t.node(id).unwrap().creates_netns() {
                bail!(
                    "isis gäller en dator, router eller värd med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            let pd_ifaces: Vec<&String> = pd_server
                .iter()
                .map(|s| &s.iface)
                .chain(pd_client.iter().flat_map(|c| c.lans.iter().chain([&c.iface])))
                .filter(|i| !i.is_empty())
                .collect();
            if !pd_ifaces.is_empty() {
                if !t.node(id).unwrap().creates_netns() {
                    bail!(
                        "pd_server och pd_client gäller en router med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                if pd_ifaces.iter().any(|i| !crate::frr::iface_name_ok(i)) {
                    bail!("Ogiltigt gränssnittsnamn i pd_server eller pd_client.");
                }
            }
            if let Some(s) = srv6 {
                if !t.node(id).unwrap().creates_netns() {
                    bail!("srv6 gäller en router med egen namnrymd, inte {}.", kind.label());
                }
                if !s.locator.trim().is_empty() && crate::srv6::locator_text(&s.locator).is_none() {
                    bail!("srv6.locator ska vara ett nät med /48 eller /64, t.ex. fc00:0:1::/48.");
                }
                if s.vrfs.iter().any(|v| !crate::frr::iface_name_ok(v)) {
                    bail!("Ogiltigt VRF-namn i srv6.");
                }
                if s.policies.iter().any(|p| !crate::srv6::name_ok(&p.name)) {
                    bail!("srv6.policies behöver namn med bokstäver, siffror, - eller _.");
                }
            }
            if let Some(m) = mpls
                && !m.loopback.is_empty()
            {
                if !t.node(id).unwrap().creates_netns() {
                    bail!("mpls gäller en router med egen namnrymd, inte {}.", kind.label());
                }
                if crate::mpls::loopback(m).is_none() {
                    bail!("mpls.loopback ska vara en IPv4-adress.");
                }
                if !m.loopback6.is_empty() && crate::mpls::loopback6_text(&m.loopback6).is_none() {
                    bail!("mpls.loopback6 ska vara en IPv6-adress.");
                }
                if m.peers.iter().any(|p| p.parse::<std::net::Ipv4Addr>().is_err()) {
                    bail!("mpls.peers ska vara IPv4-adresser.");
                }
                if !crate::mpls::password_ok(&m.password) {
                    bail!("mpls.password får bara ha synliga ASCII-tecken utan blanksteg.");
                }
                if m.ifaces.iter().any(|i| !crate::frr::iface_name_ok(i)) {
                    bail!("Ogiltigt gränssnittsnamn i mpls.");
                }
                let rd = |x: &String| crate::mpls::rd_ok(x);
                if m.vrfs
                    .iter()
                    .any(|v| !rd(&v.rd) || !v.import.iter().chain(&v.export).all(rd))
                {
                    bail!("mpls.vrfs behöver rd (och rt) skrivna som 65000:1.");
                }
                if let Some(sr) = &m.sr
                    && sr.policies.iter().any(|p| !crate::sr::name_ok(&p.name))
                {
                    bail!("mpls.sr.policies behöver namn med bokstäver, siffror, - eller _.");
                }
            }
            if let Some(b) = bfd {
                if !t.node(id).unwrap().creates_netns() {
                    bail!(
                        "bfd gäller en dator, router eller värd med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                let interval = crate::bfd::MIN_INTERVAL..=crate::bfd::MAX_INTERVAL;
                if (b.interval != 0 && !interval.contains(&b.interval)) || b.multiplier == 1 {
                    bail!("bfd: interval ska vara 0 eller 50-60000 ms och multiplier 0 eller minst 2.");
                }
            }
            if let Some(e) = evpn
                && !e.loopback.is_empty()
            {
                if !t.node(id).unwrap().creates_netns() {
                    bail!("evpn gäller en router med egen namnrymd, inte {}.", kind.label());
                }
                if crate::evpn::loopback(e).is_none() {
                    bail!("evpn.loopback ska vara en IPv4-adress.");
                }
                if e.peers
                    .iter()
                    .any(|p| p.trim().parse::<std::net::Ipv4Addr>().is_err())
                {
                    bail!("evpn.peers ska vara IPv4-adresser.");
                }
                if e.vnis.iter().any(|v| {
                    !(1..=crate::evpn::MAX_VNI).contains(&v.vni)
                        || v.ifaces.iter().any(|i| !crate::frr::iface_name_ok(i.trim()))
                }) {
                    bail!("Varje VNI i evpn ska vara 1 till 16777215 med giltiga gränssnittsnamn.");
                }
                if e.gateways.iter().any(|g| {
                    g.addresses.is_empty()
                        || g.addresses
                            .iter()
                            .any(|a| crate::evpn_gw::parse_address(a).is_none())
                        || (!g.vrf.trim().is_empty() && crate::vrf::check_name(g.vrf.trim()).is_err())
                }) {
                    bail!("Varje gateway i evpn ska ha värdadresser med prefix och ett giltigt VRF-namn.");
                }
                if e.l3vnis
                    .iter()
                    .any(|l| !(1..=crate::evpn::MAX_VNI).contains(&l.vni))
                {
                    bail!("Varje l3vni i evpn ska vara 1 till 16777215.");
                }
                if crate::evpn_gw::mac(e).is_none() {
                    bail!("evpn.anycast_mac ska vara en unicastadress, t.ex. 02:00:00:00:00:fe.");
                }
            }
            if nat64.is_some() && !t.node(id).unwrap().creates_netns() {
                bail!("nat64 gäller en router med egen namnrymd, inte {}.", kind.label());
            }
            if let Some(Nat64Set::Config(c)) = nat64
                && (crate::nat64::parse_prefix(&c.prefix).is_none()
                    || crate::nat64::parse_pool(&c.pool).is_none())
            {
                bail!("nat64.prefix ska vara ett IPv6-nät /96 och nat64.pool ett IPv4-nät /16 till /28.");
            }
            if let Some(a) = service_dns64.as_deref()
                && !a.trim().is_empty()
                && crate::nat64::parse_prefix(a).is_none()
            {
                bail!("DNS64-prefixet \"{}\" ska vara ett IPv6-nät /96.", a.trim());
            }
            if pim.is_some() && !t.node(id).unwrap().creates_netns() {
                bail!("pim gäller en router med egen namnrymd, inte {}.", kind.label());
            }
            if let Some(PimSet::Config(p)) = pim
                && (crate::pim::rp(p).is_none()
                    || crate::pim::range(p).is_none()
                    || p.ifaces
                        .iter()
                        .any(|i| !crate::frr::iface_name_ok(i.iface.trim())))
            {
                bail!("pim kräver rp (en IPv4-adress), ett giltigt range och giltiga gränssnittsnamn.");
            }
            if multicast.is_some() && !kind.is_switch() {
                bail!("multicast gäller en switch, inte {}.", kind.label());
            }
            if let Some(McastSet::Config(m)) = multicast
                && m.groups.iter().any(|g| {
                    crate::mcast::group_ok(&g.group).is_none() || !crate::frr::iface_name_ok(&g.port)
                })
            {
                bail!("multicast.groups behöver en multicastgrupp och en port.");
            }
            if let Some(IsisSet::Config(c)) = isis {
                if crate::isis::area_of(&c.area).is_none() {
                    bail!("IS-IS-arean ska se ut som 49.0001.");
                }
                if crate::isis::levels(&c.level).is_none()
                    || c.ifaces.iter().any(|x| crate::isis::levels(&x.level).is_none())
                {
                    bail!("IS-IS-nivån ska vara 1, 2 eller tom.");
                }
                if !crate::isis::password_ok(&c.password) {
                    bail!("IS-IS-lösenordet får bara ha synliga ASCII-tecken utan blanksteg.");
                }
                if c.ifaces
                    .iter()
                    .any(|x| !crate::frr::iface_name_ok(x.iface.trim()))
                {
                    bail!("Ogiltigt gränssnittsnamn i isis.");
                }
            }
            let isis_defaults = crate::isis::defaults(t, t.node(id).unwrap());
            if let Some(IsisSet::Config(c)) = isis
                && !c.system_id.trim().is_empty()
                && crate::isis::system_id(t.node(id).unwrap(), c).is_none()
            {
                bail!("IS-IS system-id ska se ut som 0000.0000.0001.");
            }
            if let Some(w) = wan {
                for u in &w.uplinks {
                    if !crate::frr::iface_name_ok(u.iface.trim())
                        || u.gateway.trim().parse::<std::net::Ipv4Addr>().is_err()
                    {
                        bail!("Varje internetlänk behöver iface (t.ex. eth1) och en IPv4-gateway.");
                    }
                }
            }
            for i in rip_ifaces.iter().flatten() {
                if !crate::frr::iface_name_ok(i.iface.trim()) {
                    bail!(
                        "\"{}\" är inget giltigt gränssnittsnamn (t.ex. eth0).",
                        i.iface.trim()
                    );
                }
            }
            if nameservers.is_some() && !t.node(id).unwrap().creates_netns() {
                bail!(
                    "nameservers gäller en nod med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            if let Some(list) = &ntp_servers {
                if !t.node(id).unwrap().creates_netns() {
                    bail!(
                        "ntp_servers gäller en nod med egen namnrymd, inte {}.",
                        kind.label()
                    );
                }
                for a in list {
                    let a = a.trim();
                    if !a.is_empty() && a.parse::<std::net::Ipv4Addr>().is_err() {
                        bail!("Tidsservern \"{a}\" är ingen IPv4-adress.");
                    }
                }
            }
            if (syslog_server.is_some() || syslog_tcp.is_some()) && !t.node(id).unwrap().creates_netns() {
                bail!(
                    "syslog_server gäller en nod med egen namnrymd, inte {}.",
                    kind.label()
                );
            }
            if let Some(a) = &syslog_server
                && !a.trim().is_empty()
                && a.trim().parse::<std::net::Ipv4Addr>().is_err()
            {
                bail!("Loggservern \"{}\" är ingen IPv4-adress.", a.trim());
            }
            if let Some(c) = &service_community {
                let kind = service_engine.map(|e| e.kind()).or(existing_kind);
                if !matches!(kind, Some(ServiceKind::Snmp | ServiceKind::Monitor))
                    && service_targets.is_none()
                {
                    bail!("service_community gäller en SNMP-agent eller en övervakning.");
                }
                if !c.trim().is_empty() && !crate::monitor::community_ok(c.trim()) {
                    bail!(
                        "Communitysträngen får bara ha 1-32 bokstäver, siffror, punkt, understreck och bindestreck."
                    );
                }
            }
            if let Some(list) = &service_siem_rules {
                let kind = service_engine.map(|e| e.kind()).or(existing_kind);
                if kind != Some(ServiceKind::Siem) {
                    bail!("service_siem_rules gäller ett SIEM (service_engine siem).");
                }
                if list.len() > crate::siem::rules::RULES_MAX {
                    bail!("Ett SIEM har högst {} regler.", crate::siem::rules::RULES_MAX);
                }
                for r in list {
                    if let Some(why) = crate::siem::rules::problem(r) {
                        bail!("Regeln \"{}\": {why}.", r.name);
                    }
                }
            }
            if let Some(list) = &service_targets {
                if let Some(e) = service_engine
                    && e.kind() != ServiceKind::Monitor
                {
                    bail!(
                        "service_targets gäller en övervakning, men service_engine är {}.",
                        e.label()
                    );
                }
                for a in list {
                    let a = a.trim();
                    if !a.is_empty() && a.parse::<std::net::Ipv4Addr>().is_err() {
                        bail!("Målet \"{a}\" är ingen IPv4-adress.");
                    }
                }
            }
            if let Some(e) = service_engine
                && dns_fields
                && e.kind() != ServiceKind::Dns
            {
                bail!(
                    "service_zones, service_records, service_forwarders, service_listen och \
                     service_dns64 gäller en DNS-tjänst, men service_engine är {}.",
                    e.label()
                );
            }
            if let Some(e) = service_engine
                && balancer_fields
                && !e.suits(ServiceKind::Balancer)
            {
                bail!(
                    "service_backends, service_algorithm och service_health_check gäller en \
                     lastbalanserare, men service_engine är {}.",
                    e.label()
                );
            }
            if let Some(e) = service_engine
                && vpn_fields
                && e.kind() != ServiceKind::Vpn
            {
                bail!(
                    "service_vpn_mode, service_vpn_address, service_vpn_networks och \
                     service_vpn_gateway gäller en VPN-gateway, men service_engine är {}.",
                    e.label()
                );
            }
            if vpn_fields && (dns_fields || balancer_fields || proxy_fields || db_fields) {
                bail!(
                    "VPN-gatewayns fält kan inte sättas i samma ändring som fälten för en annan \
                     tjänst, eftersom en tjänst bara är ett slags tjänst."
                );
            }
            if let Some(a) = &service_vpn_address
                && !a.trim().is_empty()
                && !crate::vpn::cidr_ok(a)
            {
                bail!(
                    "Tunneladressen \"{}\" är ingen adress med prefix (t.ex. 10.99.0.1/24).",
                    a.trim()
                );
            }
            if let Some(nets) = &service_vpn_networks {
                for n in nets {
                    if !crate::vpn::cidr_ok(n) {
                        bail!("Nätet \"{}\" är inget nät (t.ex. 10.20.0.0/24).", n.trim());
                    }
                }
            }
            if let Some(g) = &service_vpn_gateway {
                let g = g.trim();
                if g.len() > 253
                    || !g
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
                {
                    bail!("Gatewayn \"{g}\" är varken en adress eller ett namn (t.ex. 10.10.0.1).");
                }
            }
            if let Some(e) = service_engine
                && db_fields
                && *e != ServiceEngine::Postgres
            {
                bail!(
                    "service_database, service_db_user, service_db_password, \
                     service_allowed_networks och service_sql gäller en databasserver, men \
                     service_engine är {}.",
                    e.label()
                );
            }
            if let Some(e) = service_engine
                && proxy_fields
                && e.kind() != ServiceKind::Proxy
            {
                bail!(
                    "service_blocked_domains och service_allowed_networks gäller en \
                     proxyserver, men service_engine är {}.",
                    e.label()
                );
            }
            if proxy_fields && (dns_fields || balancer_fields) {
                bail!(
                    "Proxyns fält kan inte sättas i samma ändring som DNS-fälten eller \
                     lastbalanserarfälten, eftersom en tjänst bara är ett slags tjänst."
                );
            }
            if proxy_fields && db_fields {
                bail!(
                    "Proxyns fält kan inte sättas i samma ändring som databasfälten, \
                     eftersom en tjänst bara är ett slags tjänst."
                );
            }
            if dns_fields && balancer_fields {
                bail!(
                    "DNS-fälten och lastbalanserarfälten kan inte sättas i samma ändring, eftersom \
                     en tjänst är antingen en DNS-server eller en lastbalanserare."
                );
            }
            if db_fields && (dns_fields || balancer_fields) {
                bail!(
                    "Databasfälten kan inte sättas i samma ändring som DNS-fälten eller \
                     lastbalanserarfälten, eftersom en tjänst bara är ett slags tjänst."
                );
            }
            if let Some(db) = &service_database
                && !db.trim().is_empty()
                && !crate::postgres::name_ok(db.trim())
            {
                bail!(
                    "Databasnamnet \"{}\" får bara ha gemener, siffror och _ (högst 63 tecken).",
                    db.trim()
                );
            }
            if let Some(u) = &service_db_user
                && !u.trim().is_empty()
                && !crate::postgres::name_ok(u.trim())
            {
                bail!(
                    "Databasanvändaren \"{}\" får bara ha gemener, siffror och _ (högst 63 tecken).",
                    u.trim()
                );
            }
            if let Some(p) = &service_db_password
                && !p.is_empty()
                && !crate::postgres::password_ok(p)
            {
                bail!("Databaslösenordet får inte innehålla styrtecken (högst 128 tecken).");
            }
            if let Some(nets) = &service_allowed_networks {
                for n in nets {
                    let n = n.trim();
                    if !n.is_empty() && crate::postgres::network_ok(n).is_none() {
                        bail!("Nätet \"{n}\" är inte ett giltigt nät (t.ex. 10.0.0.0/24).");
                    }
                }
            }
            if let Some(domains) = &service_blocked_domains {
                for d in domains {
                    let name = d.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !name.is_empty() && !crate::proxy::domain_ok(&name) {
                        bail!("\"{d}\" är inte ett giltigt domännamn (t.ex. exempel.se).");
                    }
                }
            }
            if let Some(ns) = &nameservers {
                for a in ns {
                    let a = a.trim();
                    if !a.is_empty() && a.parse::<std::net::IpAddr>().is_err() {
                        bail!("Namnservern \"{a}\" är ingen IP-adress.");
                    }
                }
            }
            if let Some(f) = &service_forwarders {
                for a in f {
                    let a = a.trim();
                    if !a.is_empty() && a.parse::<std::net::IpAddr>().is_err() {
                        bail!("Vidarebefordraren \"{a}\" är ingen IP-adress.");
                    }
                }
            }
            if let Some(a) = service_listen.as_deref()
                && !a.trim().is_empty()
                && a.trim().parse::<std::net::IpAddr>().is_err()
            {
                bail!("Den lyssnande adressen \"{}\" är ingen IP-adress.", a.trim());
            }
            if let Some(bs) = &service_backends {
                for b in bs {
                    if b.address.trim().parse::<std::net::IpAddr>().is_err() {
                        bail!("Backend-adressen \"{}\" är ingen IP-adress.", b.address.trim());
                    }
                }
            }
            if service_records.is_some() {
                let has_zone = match &service_zones {
                    Some(z) => !z.is_empty(),
                    None => t
                        .node(id)
                        .and_then(|n| n.ns.services.first())
                        .is_some_and(|s| !s.zones.is_empty()),
                };
                if !has_zone {
                    bail!(
                        "service_records gäller den första zonen, men tjänsten har ingen zon. \
                         Sätt service_zones först."
                    );
                }
            }
            if (vm_system.is_some()
                || vm_image.is_some()
                || vm_addrs.is_some()
                || vm_gateway.is_some()
                || vm_netboot.is_some())
                && kind != NodeKind::Vm
            {
                bail!(
                    "vm_system, vm_image, vm_addrs, vm_gateway och vm_netboot gäller bara en VM, inte {}.",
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
            if (aws_instance.is_some() || aws_addrs.is_some() || aws_routes.is_some() || aws_port.is_some())
                && kind != NodeKind::Aws
            {
                bail!(
                    "aws_instance, aws_addrs, aws_routes och aws_port gäller bara en AWS-enhet, inte {}.",
                    kind.label()
                );
            }
            if let Some(v) = aws_instance {
                let opt = |v: &Option<String>| v.as_deref().unwrap_or("").trim().to_string();
                let (profile, region) = (opt(&v.profile), opt(&v.region));
                if !crate::aws::valid_instance_id(v.instance_id.trim())
                    || (!profile.is_empty() && !crate::aws::valid_profile(&profile))
                    || (!region.is_empty() && !crate::aws::valid_region(&region))
                {
                    bail!(
                        "aws_instance behöver ett instans-id (i-...) och eventuellt giltig profil och region (se natlabb_aws_list_instances)."
                    );
                }
            }
            if let Some(a) = aws_addrs {
                for x in a {
                    check_cidr(x)?;
                }
            }
            if let Some(r) = aws_routes {
                for x in r {
                    check_azure_route(x)?;
                }
            }
            if let Some(p) = aws_port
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
            if let Some(g) = gateway6
                && !g.trim().is_empty()
                && g.trim().parse::<std::net::Ipv6Addr>().is_err()
            {
                bail!("IPv6-gatewayen \"{g}\" är ingen IPv6-adress.");
            }
            if let Some(list) = router_advertisements {
                if !list.is_empty() && kind != NodeKind::Router {
                    bail!("Router advertisements går bara att skicka från en router.");
                }
                for r in list {
                    if r.iface.trim().is_empty() {
                        bail!("Ange vilket gränssnitt routern ska annonsera på (iface).");
                    }
                    if r.dhcp6
                        && let Err(e) = crate::dhcp::pool6_size(r)
                    {
                        bail!("{e}");
                    }
                    if let Some(d) = r
                        .dns
                        .iter()
                        .find(|d| d.trim().parse::<std::net::Ipv6Addr>().is_err())
                    {
                        bail!("DNS-servern \"{d}\" är ingen IPv6-adress.");
                    }
                }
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
            if let Some(w) = &nat_iface
                && !w.trim().is_empty()
                && !crate::nat::iface_ok(w.trim())
            {
                bail!(
                    "WAN-gränssnittet \"{}\" är inte ett giltigt gränssnittsnamn.",
                    w.trim()
                );
            }
            // Portvidarebefordran tolkas före något ändras, så att en felformad
            // rad inte lämnar en halv ändring.
            let parsed_forwards = match &forward_ports {
                Some(list) => {
                    let mut out = Vec::new();
                    for s in list {
                        let x = s.trim();
                        let f = crate::nat::parse_forward(x).ok_or_else(|| {
                            anyhow!(
                                "\"{x}\" är ingen portvidarebefordran (t.ex. \
                                 \"8080:tcp:10.0.0.10:80\" eller \
                                 \"8080:tcp:[fd00::10]:80\")."
                            )
                        })?;
                        out.push(f);
                    }
                    Some(out)
                }
                None => None,
            };
            // Brandväggens zoner och regler tolkas också före något ändras, så
            // att en felformad rad inte lämnar en halv ändring.
            let parsed_zones = match &firewall_zones {
                Some(list) => {
                    let mut out = Vec::new();
                    for s in list {
                        let z = crate::firewall::parse_zone(s).ok_or_else(|| {
                            anyhow!("\"{s}\" är ingen brandväggszon (t.ex. \"inside:eth0:neka\").")
                        })?;
                        out.push(z);
                    }
                    Some(out)
                }
                None => None,
            };
            let parsed_rules = match &firewall_rules {
                Some(list) => {
                    let mut out = Vec::new();
                    for s in list {
                        let r = crate::firewall::parse_rule(s).ok_or_else(|| {
                            anyhow!(
                                "\"{s}\" är ingen brandväggsregel (t.ex. \
                                 \"inside:outside:tcp:443:tillåt:logga\")."
                            )
                        })?;
                        out.push(r);
                    }
                    Some(out)
                }
                None => None,
            };
            if let Some(img) = vm_image
                && !img.is_empty()
                && crate::vm::find_image(img).is_none()
            {
                let ids: Vec<&str> = crate::vm::catalog().iter().map(|i| i.id).collect();
                bail!("Okänd avbild \"{img}\". Finns: {}.", ids.join(", "));
            }
            let system = match vm_system.as_deref().map(str::trim) {
                None => None,
                Some("" | "none") => Some(None),
                Some(s) => Some(Some(crate::model::NetSystem::parse(s).ok_or_else(|| {
                    anyhow!("Okänt system \"{s}\". Finns: mikrotik, opnsense, vyos, none.")
                })?)),
            };
            let n = t.node_mut(id).unwrap();
            let mut parts = Vec::new();
            if let Some(s) = system {
                crate::vmsys::set_system(n, s);
                parts.push(format!("system {}", s.map_or("vanlig VM", |s| s.label())));
            }
            if let Some(g) = gateway {
                n.ns.gateway = g.trim().to_string();
                parts.push(format!("gateway \"{}\"", g.trim()));
            }
            if switch_fields {
                if dot1x_address.as_ref().is_some_and(|a| a.trim().is_empty()) {
                    n.switch.dot1x = None;
                    parts.push("802.1X-inställningarna borttagna".into());
                } else {
                    let d = n.switch.dot1x.get_or_insert_with(Dot1x::default);
                    if let Some(a) = dot1x_address {
                        d.address = a.trim().to_string();
                    }
                    if let Some(a) = dot1x_server {
                        d.server = a.trim().to_string();
                    }
                    if let Some(a) = dot1x_secret {
                        d.secret = a.trim().to_string();
                    }
                    if let Some(v) = dot1x_vlan {
                        d.vlan = (*v != 0).then_some(*v);
                    }
                    parts.push("802.1X på switchen".into());
                }
            }
            if let Some(config) = service_tacacs {
                if !n.creates_netns() {
                    bail!("En TACACS+-server kräver en dator, server eller router.");
                }
                if let Some(problem) = config.problems().first() {
                    bail!("TACACS+: {problem}");
                }
                if !n.ns.services.iter().any(crate::aaa::service::is_tacacs) {
                    n.ns.services.push(crate::model::Service {
                        kind: ServiceKind::Tacacs,
                        engine: ServiceEngine::Tacacs,
                        ..Default::default()
                    });
                }
                if let Some(s) =
                    n.ns.services
                        .iter_mut()
                        .find(|s| crate::aaa::service::is_tacacs(s))
                {
                    s.tacacs = (**config).clone();
                }
                parts.push("TACACS+-server".into());
            }
            if let Some(new) = ssh {
                parts.push(if new.enabled {
                    format!("SSH på ({} användare)", new.users.len())
                } else {
                    "SSH av".into()
                });
                n.ssh = new;
            }
            if let Some(on) = lldp {
                if *on && !crate::lldp::supported(n.kind) {
                    bail!("LLDP går inte på {}.", n.kind.label());
                }
                n.lldp = *on;
                parts.push(if *on { "LLDP på".into() } else { "LLDP av".into() });
            }
            if let Some(list) = mirrors {
                n.switch.mirrors = list.clone();
                parts.push(format!("{} portspeglingar", list.len()));
            }
            let guard_fields = ra_guard.is_some() || dhcp6_guard.is_some();
            let turns_on = *snooping == Some(true) || *ra_guard == Some(true) || *dhcp6_guard == Some(true);
            let ports = snooping_trusted.is_some() || snooping_rate_limit.is_some();
            if n.switch.snooping.is_some() || turns_on || ports {
                let fresh = n.switch.snooping.is_none();
                let mut s = n.switch.snooping.take().unwrap_or_else(|| Snooping {
                    ipv4: false,
                    trusted: suggested,
                    ..Snooping::default()
                });
                // Bara portar eller takt slår på snoopingen, som förut.
                match snooping {
                    Some(on) => s.ipv4 = *on,
                    None if ports && fresh && !guard_fields => s.ipv4 = true,
                    None => {}
                }
                if let Some(on) = ra_guard {
                    s.ra_guard = *on;
                }
                if let Some(on) = dhcp6_guard {
                    s.dhcp6_guard = *on;
                }
                if let Some(list) = snooping_trusted {
                    s.trusted = list.iter().map(|p| p.trim().to_string()).collect();
                }
                if let Some(r) = snooping_rate_limit {
                    s.rate_limit = (*r != 0).then_some(*r);
                }
                if snooping.is_some() || guard_fields || ports {
                    let mut on = Vec::new();
                    if s.ipv4 {
                        on.push("DHCP snooping");
                    }
                    if s.ra_guard {
                        on.push("RA Guard");
                    }
                    if s.dhcp6_guard {
                        on.push("DHCPv6 Guard");
                    }
                    parts.push(if on.is_empty() {
                        "portskyddet av".to_string()
                    } else {
                        format!(
                            "{} med betrodda portar: {}",
                            on.join(", "),
                            if s.trusted.is_empty() {
                                "inga".to_string()
                            } else {
                                s.trusted.join(", ")
                            }
                        )
                    });
                }
                n.switch.snooping = (!s.is_off()).then_some(s);
            } else if *snooping == Some(false) || guard_fields {
                parts.push("portskyddet av".into());
            }
            if let Some(g) = gateway6 {
                n.ns.gateway6 = g.trim().to_string();
                parts.push(format!("IPv6-gateway \"{}\"", g.trim()));
            }
            if let Some(on) = ipv6 {
                n.ns.disable_ipv6 = !*on;
                parts.push(format!("IPv6 {}", if *on { "på" } else { "avstängt" }));
            }
            if let Some(list) = router_advertisements {
                n.ns.ra = list.clone();
                parts.push(format!("IPv6-annonser ({})", list.len()));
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
            if let Some(w) = nat_iface {
                n.ns.nat_iface = w.trim().to_string();
                parts.push(if n.ns.nat_iface.is_empty() {
                    "WAN-gränssnittet borttaget".into()
                } else {
                    format!("WAN-gränssnitt \"{}\"", n.ns.nat_iface)
                });
            }
            if let Some(f) = firewall {
                n.ns.firewall = *f;
                parts.push(format!("standardbrandvägg {}", if *f { "på" } else { "av" }));
            }
            if let Some(f) = nat66 {
                n.ns.nat66 = *f;
                parts.push(format!("IPv6-maskering {}", if *f { "på" } else { "av" }));
            }
            if let Some(list) = parsed_zones {
                n.ns.firewall_zones = list;
                parts.push(if n.ns.firewall_zones.is_empty() {
                    "brandväggens zoner borttagna".into()
                } else {
                    format!("brandväggens zoner ({})", n.ns.firewall_zones.len())
                });
            }
            if let Some(list) = parsed_rules {
                n.ns.firewall_rules = list;
                parts.push(if n.ns.firewall_rules.is_empty() {
                    "brandväggens regler borttagna".into()
                } else {
                    format!("brandväggens regler ({})", n.ns.firewall_rules.len())
                });
            }
            if let Some(list) = parsed_forwards {
                n.ns.forwards = list;
                parts.push(if n.ns.forwards.is_empty() {
                    "portvidarebefordran borttagen".into()
                } else {
                    format!("{} portvidarebefordran", n.ns.forwards.len())
                });
            }
            if let Some(b) = vm_netboot {
                n.vm.netboot = *b;
                parts.push(format!("nätverksstart {}", if *b { "på" } else { "av" }));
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
            if let Some(v) = aws_instance {
                let opt = |v: &Option<String>| v.as_deref().unwrap_or("").trim().to_string();
                let (profile, region, id) = (opt(&v.profile), opt(&v.region), v.instance_id.trim());
                let a = &mut n.aws;
                if a.profile != profile || a.region != region || a.instance_id != id {
                    // En annan instans: den gamla anslutningen gäller inte längre.
                    a.remote_pubkey.clear();
                    a.public_ip.clear();
                    a.name.clear();
                }
                (a.profile, a.region, a.instance_id) = (profile, region, id.to_string());
                parts.push(format!("AWS-instans {id}"));
            }
            if let Some(a) = aws_addrs {
                n.aws.addrs = a.iter().map(|x| x.trim().to_string()).collect();
                parts.push("AWS-instansens adresser".into());
            }
            if let Some(r) = aws_routes {
                n.aws.routes = r.iter().map(|x| x.trim().to_string()).collect();
                parts.push("AWS-instansens rutter".into());
            }
            if let Some(p) = aws_port {
                n.aws.port = *p;
                parts.push(format!("port {p}"));
            }
            if let Some(e) = engine {
                n.container.engine = *e;
                parts.push(format!("motor {}", e.label()));
            }
            if let Some(i) = image {
                n.container.image = i.trim().to_string();
                parts.push(format!("avbild \"{}\"", i.trim()));
            }
            if let Some(c) = command {
                n.container.command = c.clone();
                parts.push("kommando".into());
            }
            if let Some(c) = container_name {
                n.container.name = c.trim().to_string();
                parts.push(format!("containernamn \"{}\"", c.trim()));
            }
            if let Some(role) = kubernetes {
                if n.kind != NodeKind::Container {
                    bail!("kubernetes gäller bara en container.");
                }
                let cluster = n.container.k8s.take().map(|k| k.cluster).unwrap_or_default();
                let role = match role.as_str() {
                    "off" => None,
                    "server" => Some(crate::k8s::Role::Server),
                    "agent" => Some(crate::k8s::Role::Agent),
                    other => bail!("kubernetes ska vara server, agent eller off (fick \"{other}\")."),
                };
                match role {
                    Some(role) => {
                        n.container.k8s = Some(crate::k8s::K8sNode { cluster, role });
                        n.container.image = crate::k8s::VERSIONS[0].k3s.into();
                        n.appliance = crate::model::Appliance::Kubernetes;
                        parts.push(format!(
                            "Kubernetes-nod ({}). {}",
                            role.name(),
                            crate::k8s::PRIVILEGED_WARNING
                        ));
                    }
                    None => {
                        n.appliance = crate::model::Appliance::None;
                        parts.push("inte längre Kubernetes-nod".into());
                    }
                }
            }
            if let Some(c) = k8s_cluster {
                let Some(k) = n.container.k8s.as_mut() else {
                    bail!("k8s_cluster gäller bara en Kubernetes-nod.");
                };
                let c = c.trim();
                if !c.is_empty() && !crate::k8s::valid_name(c) {
                    bail!("Klusternamnet får bara ha små bokstäver, siffror och -.");
                }
                k.cluster = c.to_string();
                parts.push(format!("Kubernetes-kluster \"{c}\""));
            }
            if let Some(x) = existing {
                n.container.existing = *x;
                parts.push(if *x {
                    "befintlig container".into()
                } else {
                    "ny container".into()
                });
            }
            if *ospf == Some(false) {
                n.ns.routing.ospf = None;
                parts.push("OSPF av".into());
            }
            if *ospf == Some(true) || ospf_fields {
                if n.ns.routing.ospf.is_none() {
                    n.ns.forwarding = true;
                    parts.push("OSPF på".into());
                }
                let o = n.ns.routing.ospf.get_or_insert_with(|| ospf_defaults.clone());
                if let Some(r) = ospf_router_id {
                    o.router_id = r.trim().to_string();
                    parts.push("router-id".into());
                }
                if let Some(list) = ospf_ifaces {
                    o.ifaces = list
                        .iter()
                        .map(|i| crate::frr::OspfIface {
                            iface: i.iface.trim().to_string(),
                            area: i.area.trim().to_string(),
                            ..i.clone()
                        })
                        .collect();
                    parts.push("OSPF-gränssnitt".into());
                }
                if let Some(d) = ospf_default_originate {
                    o.default_originate = *d;
                    parts.push(if *d {
                        "annonserar standardrutten".into()
                    } else {
                        "annonserar inte standardrutten".into()
                    });
                }
                if let Some(h) = ospf_hello {
                    o.hello = *h;
                    parts.push(format!("OSPF:s hello-tid {h} s"));
                }
            }
            if let Some(e) = eigrp {
                if e.asn == 0 {
                    n.ns.eigrp = None;
                    parts.push("EIGRP av".into());
                } else {
                    n.ns.eigrp = Some(e.clone());
                    n.ns.forwarding = true;
                    parts.push(format!("EIGRP AS {}", e.asn));
                }
            }
            if let Some(list) = hsrp {
                n.ns.hsrp = list.clone();
                for g in &mut n.ns.hsrp {
                    g.iface = g.iface.trim().to_string();
                    g.address = g.address.trim().to_string();
                    for t in &mut g.track {
                        t.iface = t.iface.trim().to_string();
                    }
                }
                if n.ns.hsrp.is_empty() {
                    parts.push("HSRP av".into());
                } else {
                    n.ns.forwarding = true;
                    parts.push("HSRP".into());
                }
            }
            if let Some(list) = vrrp {
                n.ns.vrrp = list
                    .iter()
                    .map(|v| crate::vrrp::VrrpInstance {
                        iface: v.iface.trim().to_string(),
                        address: v.address.trim().to_string(),
                        track: v.track.trim().to_string(),
                        ..v.clone()
                    })
                    .collect();
                if n.ns.vrrp.is_empty() {
                    parts.push("VRRP av".into());
                } else {
                    n.ns.forwarding = true;
                    parts.push("VRRP".into());
                }
            }
            if let Some(c) = pppoe {
                n.ns.pppoe = (!c.iface.trim().is_empty()).then(|| crate::pppoe::PppoeClient {
                    iface: c.iface.trim().to_string(),
                    username: c.username.trim().to_string(),
                    ..c.clone()
                });
                n.ns.forwarding |= n.ns.pppoe.is_some();
                parts.push(
                    if n.ns.pppoe.is_some() {
                        "PPPoE-uppringning"
                    } else {
                        "PPPoE-uppringning av"
                    }
                    .into(),
                );
            }
            if let Some(list) = gre {
                n.ns.gre = list.clone();
                n.ns.forwarding |= !n.ns.gre.is_empty();
                parts.push(
                    if n.ns.gre.is_empty() {
                        "tunnlar av"
                    } else {
                        "GRE-tunnlar"
                    }
                    .into(),
                );
            }
            if let Some(d) = dmvpn {
                n.ns.dmvpn = (!d.tunnel.trim().is_empty()).then(|| d.clone());
                n.ns.forwarding |= n.ns.dmvpn.is_some();
                parts.push(if n.ns.dmvpn.is_some() { "DMVPN" } else { "DMVPN av" }.into());
            }
            if let Some(a) = ap {
                let on = !a.ssid.trim().is_empty();
                let old = n.ns.ap.take();
                n.ns.ap = on.then(|| {
                    let mut new = crate::wifi::ApConfig {
                        ssid: a.ssid.trim().to_string(),
                        ..a.clone()
                    };
                    // Utelämnade lösenord behålls för nät med samma namn.
                    for s in &mut new.extra {
                        s.ssid = s.ssid.trim().to_string();
                        let before = old.iter().flat_map(|o| &o.extra).find(|x| x.ssid == s.ssid);
                        if s.password.is_empty() {
                            s.password = before.map(|x| x.password.clone()).unwrap_or_default();
                        }
                    }
                    if let Some(r) = &mut new.radius
                        && r.secret.is_empty()
                    {
                        let before = old.as_ref().and_then(|o| o.radius.as_ref());
                        r.secret = before.map(|x| x.secret.clone()).unwrap_or_default();
                    }
                    if new.password.is_empty() {
                        new.password = old
                            .as_ref()
                            .filter(|o| o.ssid == new.ssid)
                            .map(|o| o.password.clone())
                            .unwrap_or_default();
                    }
                    new
                });
                if on {
                    n.appliance = crate::model::Appliance::Accesspunkt;
                } else if n.appliance == crate::model::Appliance::Accesspunkt {
                    n.appliance = crate::model::Appliance::None;
                }
                parts.push(if on { "accesspunkt" } else { "accesspunkt av" }.into());
            }
            if let Some(s) = pppoe_server {
                n.ns.pppoe_server = (!s.iface.trim().is_empty()).then(|| s.clone());
                n.ns.forwarding |= n.ns.pppoe_server.is_some();
                parts.push(
                    if n.ns.pppoe_server.is_some() {
                        "PPPoE-leverantör"
                    } else {
                        "PPPoE-leverantör av"
                    }
                    .into(),
                );
            }
            if *bgp == Some(false) {
                n.ns.routing.bgp = None;
                parts.push("BGP av".into());
            }
            if *bgp == Some(true) || bgp_fields {
                if n.ns.routing.bgp.is_none() {
                    n.ns.forwarding = true;
                    parts.push("BGP på".into());
                }
                let b = n.ns.routing.bgp.get_or_insert_with(crate::frr::bgp_defaults);
                if let Some(a) = bgp_asn {
                    b.asn = *a;
                    parts.push(format!("AS {a}"));
                }
                if let Some(r) = bgp_router_id {
                    b.router_id = r.trim().to_string();
                    parts.push("BGP router-id".into());
                }
                if let Some(list) = bgp_neighbors {
                    b.neighbors = list
                        .iter()
                        .map(|x| crate::frr::BgpNeighbor {
                            address: x.address.trim().to_string(),
                            ..x.clone()
                        })
                        .collect();
                    parts.push("BGP-grannar".into());
                }
                if let Some(list) = bgp_networks {
                    b.networks = list.iter().map(|x| x.trim().to_string()).collect();
                    parts.push("BGP-nät".into());
                }
                if let Some(v) = bgp_redistribute_connected {
                    b.redistribute_connected = *v;
                    parts.push("omfördelning av anslutna nät".into());
                }
                if let Some(v) = bgp_redistribute_ospf {
                    b.redistribute_ospf = *v;
                    parts.push("omfördelning av OSPF".into());
                }
                if let Some(v) = bgp_rpki {
                    b.rpki.mode = *v;
                    parts.push(format!("RPKI: {}", v.label()));
                }
                if let Some(list) = bgp_rpki_servers {
                    b.rpki.servers = list
                        .iter()
                        .map(|a| a.trim().to_string())
                        .filter(|a| !a.is_empty())
                        .collect();
                    parts.push("RPKI-servrar".into());
                }
            }
            if *rip == Some(false) {
                n.ns.routing.rip = None;
                parts.push("RIP av".into());
            }
            if *rip == Some(true) || rip_fields {
                if n.ns.routing.rip.is_none() {
                    n.ns.forwarding = true;
                    parts.push("RIP på".into());
                }
                let r = n.ns.routing.rip.get_or_insert_with(|| rip_defaults.clone());
                if let Some(list) = rip_ifaces {
                    r.ifaces = list
                        .iter()
                        .map(|i| crate::frr::RipIface {
                            iface: i.iface.trim().to_string(),
                            passive: i.passive,
                        })
                        .collect();
                    parts.push("RIP-gränssnitt".into());
                }
                if let Some(u) = rip_update {
                    r.update = *u;
                    parts.push(format!("RIP:s uppdateringstid {u} s"));
                }
            }
            if let Some(list) = vrfs {
                let names: Vec<String> = list.iter().map(|x| x.trim().to_string()).collect();
                crate::vrf::set_names(n, &names);
                parts.push(if names.is_empty() {
                    "VRF:erna borttagna".into()
                } else {
                    format!("VRF {}", names.join(", "))
                });
            }
            if let Some(list) = vrf_routing {
                if list.iter().any(|x| x.ospf.is_some() || x.bgp.is_some()) {
                    n.ns.forwarding = true;
                }
                n.ns.routing.vrfs = list.clone();
                parts.push("routing per VRF".into());
            }
            if let Some(list) = vrf_routes {
                n.ns.routes.retain(|r| r.vrf.is_empty());
                n.ns.routes.extend(list.iter().cloned());
                parts.push("VRF-rutter".into());
            }
            if let Some(m) = mpls {
                if m.loopback.is_empty() {
                    n.ns.routing.mpls = None;
                    parts.push("MPLS av".into());
                } else {
                    n.ns.forwarding = true;
                    n.ns.routing.mpls = Some(m.clone());
                    parts.push("MPLS".into());
                }
            }
            if let Some(s) = pd_server {
                n.ns.pd_server = (!s.iface.is_empty()).then(|| s.clone());
                n.ns.forwarding |= n.ns.pd_server.is_some();
                n.ns.disable_ipv6 &= n.ns.pd_server.is_none();
                parts.push("prefixdelegering (leverantör)".into());
            }
            if let Some(c) = pd_client {
                n.ns.pd_client = (!c.iface.is_empty()).then(|| c.clone());
                n.ns.forwarding |= n.ns.pd_client.is_some();
                n.ns.disable_ipv6 &= n.ns.pd_client.is_none();
                parts.push("prefixdelegering (kund)".into());
            }
            if let Some(s) = srv6 {
                n.ns.forwarding = true;
                n.ns.disable_ipv6 = false;
                n.ns.routing.srv6 = Some(s.clone());
                parts.push("SRv6".into());
            }
            if *srv6_off == Some(true) {
                n.ns.routing.srv6 = None;
                parts.push("SRv6 av".into());
            }
            if let Some(b) = bfd {
                n.ns.routing.bfd = (*b != crate::bfd::Bfd::default()).then_some(*b);
                parts.push(format!("BFD-tider {} ms", b.timers().0));
            }
            if let Some(e) = evpn {
                if e.loopback.is_empty() {
                    n.ns.routing.evpn = None;
                    parts.push("EVPN av".into());
                } else {
                    n.ns.forwarding = true;
                    n.ns.routing.evpn = Some(e.clone());
                    parts.push(format!("EVPN med {} VNI", e.vnis.len()));
                }
            }
            match pim {
                Some(PimSet::Off(on)) => {
                    n.ns.routing.pim = on.then(crate::pim::Pim::default);
                    parts.push(if *on { "PIM på" } else { "PIM av" }.into());
                }
                Some(PimSet::Config(p)) => {
                    n.ns.forwarding = true;
                    n.ns.routing.pim = Some(p.clone());
                    parts.push(format!("PIM med RP {}", p.rp));
                }
                None => {}
            }
            match nat64 {
                Some(Nat64Set::Off(on)) => {
                    n.ns.nat64 = on.then(Default::default);
                    if *on {
                        n.ns.forwarding = true;
                        n.ns.disable_ipv6 = false;
                    }
                    parts.push(if *on { "NAT64 på" } else { "NAT64 av" }.into());
                }
                Some(Nat64Set::Config(c)) => {
                    n.ns.forwarding = true;
                    n.ns.disable_ipv6 = false;
                    n.ns.nat64 = Some(c.clone());
                    parts.push("NAT64 på".into());
                }
                None => {}
            }
            match multicast {
                Some(McastSet::Off(on)) => {
                    n.switch.multicast = on.then(Default::default);
                    parts.push("multicast ändrad".into());
                }
                Some(McastSet::Config(m)) => {
                    n.switch.multicast = Some(m.clone());
                    parts.push("multicast ändrad".into());
                }
                None => {}
            }
            match isis {
                Some(IsisSet::On(false)) => {
                    n.ns.routing.isis = None;
                    parts.push("IS-IS av".into());
                }
                Some(IsisSet::On(true)) => {
                    n.ns.forwarding = true;
                    n.ns.routing.isis.get_or_insert(isis_defaults);
                    parts.push("IS-IS på".into());
                }
                Some(IsisSet::Config(c)) => {
                    let mut c = (**c).clone();
                    if c.ifaces.is_empty() {
                        c.ifaces = isis_defaults.ifaces;
                    }
                    n.ns.forwarding = true;
                    n.ns.routing.isis = Some(c);
                    parts.push("IS-IS inställt".into());
                }
                None => {}
            }
            if let Some(w) = wan {
                if w.uplinks.is_empty() {
                    n.ns.wan = None;
                    parts.push("internetlänkarna borttagna".into());
                } else {
                    n.ns.forwarding = true;
                    n.ns.wan = Some(w.clone());
                    parts.push(format!("{} internetlänkar", w.uplinks.len()));
                }
            }
            if let Some(list) = route_maps {
                if let Some(m) = list.iter().find(|m| !crate::wan::routemap::name_ok(&m.name)) {
                    bail!("route-map-namnet \"{}\" går inte att använda.", m.name);
                }
                n.ns.route_maps = list.clone();
                parts.push(format!("{} route-maps", list.len()));
            }
            if let Some(list) = ip_policy {
                n.ns.forwarding |= !list.is_empty();
                n.ns.ip_policy = list.clone();
                parts.push("ip policy inställt".into());
            }
            if let Some(d) = domain_name {
                let d = d.trim();
                if !d.is_empty() && !crate::dns::domain_ok(d) {
                    bail!("\"{d}\" är inget domännamn.");
                }
                n.ns.domain_name = d.to_string();
                parts.push("sökdomänen ändrad".into());
            }
            if let Some(list) = policy {
                n.ns.forwarding |= !list.is_empty();
                n.ns.policy = list.clone();
                parts.push(format!("{} regler", list.len()));
            }
            if let Some(r) = ad_realm {
                n.ns.ad_realm = r.trim().to_ascii_lowercase();
                parts.push("domänmedlemskapet".into());
            }
            if let Some(ns) = nameservers {
                n.ns.nameservers = ns
                    .iter()
                    .map(|a| a.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                parts.push(if n.ns.nameservers.is_empty() {
                    "namnservrarna borttagna".into()
                } else {
                    "namnservrar".into()
                });
            }
            if let Some(v) = dns_via {
                if !n.creates_netns() {
                    bail!("dns_via gäller en nod med egen namnrymd.");
                }
                n.ns.dns_via = *v;
                parts.push("sättet att fråga DNS".into());
            }
            if let Some(p) = dns_policy {
                if !n.creates_netns() {
                    bail!("dns_policy gäller en nod med egen namnrymd.");
                }
                n.ns.dns_policy = (**p != Default::default()).then(|| p.clone());
                parts.push("DNS-regler".into());
            }
            if let Some(c) = service_dns_tls {
                let Some(s) = n.ns.services.iter_mut().find(|s| s.kind == ServiceKind::Dns) else {
                    bail!("service_dns_tls kräver en DNS-server på noden.");
                };
                s.dns_tls = (**c != Default::default()).then(|| c.clone());
                parts.push("krypterad DNS".into());
            }
            if let Some(list) = ntp_servers {
                n.ns.ntp_servers = list
                    .iter()
                    .map(|a| a.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                parts.push("tidsservrar".into());
            }
            if let Some(a) = syslog_server {
                n.ns.syslog_server = a.trim().to_string();
                parts.push("loggserver".into());
            }
            if let Some(f) = flow {
                parts.push(if f.is_some() {
                    "flödesexport".into()
                } else {
                    "flödesexporten borttagen".into()
                });
                n.flow_export = f;
            }
            if metrics == &Some(false) {
                n.metrics = None;
                parts.push("mätvärden av".into());
            }
            if measuring {
                let m = n.metrics.get_or_insert_with(Default::default);
                if let Some(list) = metrics_probes {
                    m.probes = list
                        .iter()
                        .map(|p| crate::matvarden::Probe {
                            kind: p.kind,
                            target: p.target.trim().to_string(),
                        })
                        .collect();
                }
                parts.push("mätvärden".into());
            }
            if let Some(on) = grafana {
                n.container.grafana = *on;
                if *on {
                    n.container.image = crate::matvarden::grafana::IMAGE.into();
                }
                parts.push(if *on {
                    "Grafana".into()
                } else {
                    "inte längre Grafana".into()
                });
            }
            if let Some(change) = prometheus {
                if !n.ns.services.iter().any(crate::matvarden::is_prometheus) {
                    n.ns.services.push(Service {
                        kind: ServiceKind::Prometheus,
                        engine: ServiceEngine::Prometheus,
                        ..Service::default()
                    });
                }
                if let Some(s) =
                    n.ns.services
                        .iter_mut()
                        .find(|s| crate::matvarden::is_prometheus(s))
                {
                    change.apply(&mut s.prometheus);
                }
                parts.push("Prometheus".into());
            }
            if let Some(tcp) = syslog_tcp {
                n.ns.syslog_tcp = *tcp;
                parts.push(if *tcp { "loggar med TCP" } else { "loggar med UDP" }.into());
            }
            if ntp_nets
                || service_community.is_some()
                || service_targets.is_some()
                || service_siem_rules.is_some()
                || service_engine.is_some()
                || zero_trust.is_some()
                || waf_target && (service_waf.is_some() || service_backends.is_some())
                || service_port.is_some()
                || service_page.is_some()
                || service_https.is_some()
                || service_web_cert.is_some()
                || service_dnssec_sign.is_some()
                || service_dnssec_broken.is_some()
                || service_dnssec_validate.is_some()
                || dns_fields
                || balancer_fields
                || db_fields
                || proxy_fields
                || ids_fields
                || vpn_fields
                || ipsec_fields
                || mail_fields
                || ldap_fields
                || files_fields
                || ad_fields
                || radius_fields
                || rpki_fields
            {
                // Tjänstefälten gäller nodens första tjänst. Finns ingen skapas
                // den, så att t.ex. bara porten kan sättas.
                let had_data = n.ns.services.first().and_then(crate::svcdata::kind).is_some();
                let created = n.ns.services.is_empty();
                if created {
                    n.ns.services.push(Service::default());
                }
                let s = &mut n.ns.services[0];
                let was_ids = s.kind == ServiceKind::Ids;
                if let Some(e) = service_engine {
                    // Slaget följer motorn, så att en DNS-motor ger en DNS-tjänst.
                    s.engine = *e;
                    s.kind = e.kind();
                    parts.push(format!("tjänstemotor {}", e.label()));
                }
                if ipsec_fields && !crate::ipsec::is_ipsec(s) {
                    // IPsec-fälten gör tjänsten till en IPsec-gateway, som routar
                    // mellan labbet och tunneln.
                    s.kind = ServiceKind::Vpn;
                    s.engine = ServiceEngine::Strongswan;
                    n.ns.forwarding = true;
                    parts.push("tjänsten blir en IPsec-gateway".into());
                }
                let s = &mut n.ns.services[0];
                if let Some(k) = ipsec_psk {
                    s.ipsec_psk = k.trim().to_string();
                    parts.push(if s.ipsec_psk.is_empty() {
                        "förhandsdelad nyckel skapas vid bygget".into()
                    } else {
                        "förhandsdelad nyckel".into()
                    });
                }
                if let Some(p) = ipsec_proposal {
                    s.ipsec_proposal = p.trim().to_string();
                    parts.push("krypteringsförslag".into());
                }
                if let Some(a) = ipsec_auth {
                    s.ipsec_auth = *a;
                    parts.push(format!("IPsec-inloggning ({})", a.label()));
                }
                if let Some(c) = ipsec_cert {
                    s.ipsec_cert = *c;
                    parts.push(format!("certifikat ({})", c.label()));
                }
                if dns_fields && (s.kind != ServiceKind::Dns || s.engine.kind() != ServiceKind::Dns) {
                    // DNS-fälten gör tjänsten till en DNS-server (Bind9) när
                    // ingen motor angavs.
                    s.kind = ServiceKind::Dns;
                    s.engine = ServiceEngine::Bind9;
                    parts.push("tjänsten blir en DNS-server".into());
                }
                if proxy_fields {
                    if s.kind != ServiceKind::Proxy {
                        // Proxyns fält gör tjänsten till en proxyserver. En ny
                        // tjänst får Squid när ingen motor angavs.
                        if service_engine.is_none() && (created || !s.engine.suits(ServiceKind::Proxy)) {
                            s.engine = ServiceEngine::Squid;
                        }
                        s.kind = ServiceKind::Proxy;
                        parts.push("tjänsten blir en proxyserver".into());
                    }
                    if let Some(nets) = service_allowed_networks {
                        s.allowed_networks = nets
                            .iter()
                            .map(|n| n.trim().to_string())
                            .filter(|n| !n.is_empty())
                            .collect();
                        parts.push("proxyns tillåtna nät".into());
                    }
                    if let Some(domains) = service_blocked_domains {
                        s.blocked_domains = crate::proxy::clean_blocked(domains);
                        parts.push("proxyns blockerade domäner".into());
                    }
                }
                if ids_fields {
                    if s.kind != ServiceKind::Ids {
                        // IDS/IPS-fälten gör tjänsten till en IDS/IPS. En ny
                        // tjänst får Suricata när ingen motor angavs.
                        if service_engine.is_none() && (created || !s.engine.suits(ServiceKind::Ids)) {
                            s.engine = ServiceEngine::Suricata;
                        }
                        s.kind = ServiceKind::Ids;
                        parts.push("tjänsten blir en IDS/IPS".into());
                    }
                    if let Some(m) = service_ids_mode {
                        s.ids_mode = *m;
                        parts.push(format!("IDS/IPS-läge {}", m.label()));
                    }
                    if let Some(i) = service_ids_iface {
                        s.ids_iface = i.trim().to_string();
                        parts.push("IDS-gränssnittet".into());
                    }
                    if let Some(r) = service_ids_rules {
                        s.ids_rules = r.clone();
                        parts.push("IDS/IPS-reglerna".into());
                    }
                }
                // En tjänst som blir en IDS/IPS utan regler får standardreglerna, så
                // att den larmar direkt. Regler som anges i samma ändring behålls.
                if !was_ids
                    && s.kind == ServiceKind::Ids
                    && s.ids_rules.is_empty()
                    && service_ids_rules.is_none()
                {
                    s.ids_rules = crate::ids::default_rules();
                    parts.push("standardreglerna".into());
                }
                if ntp_nets && let Some(nets) = service_allowed_networks {
                    s.allowed_networks = nets
                        .iter()
                        .map(|n| n.trim().to_string())
                        .filter(|n| !n.is_empty())
                        .collect();
                    parts.push("tidsserverns tillåtna nät".into());
                }
                if let Some(list) = service_targets {
                    if s.kind != ServiceKind::Monitor {
                        s.kind = ServiceKind::Monitor;
                        s.engine = ServiceEngine::Netsnmp;
                        parts.push("tjänsten blir en övervakning".into());
                    }
                    s.targets = list
                        .iter()
                        .map(|a| a.trim().to_string())
                        .filter(|a| !a.is_empty())
                        .collect();
                    parts.push("övervakningens mål".into());
                }
                if let Some(r) = service_siem_rules {
                    s.siem_rules = r.clone();
                    parts.push("SIEM-reglerna".into());
                }
                if let Some(c) = service_community {
                    s.community = c.trim().to_string();
                    parts.push("communitysträngen".into());
                }
                if let Some(p) = service_port {
                    s.port = *p;
                    parts.push(if *p == 0 {
                        "tjänsten på standardporten".into()
                    } else {
                        format!("tjänsteport {p}")
                    });
                }
                if let Some(h) = service_https {
                    s.https = *h;
                    parts.push(format!("HTTPS {}", if *h { "på" } else { "av" }));
                }
                if let Some(c) = service_web_cert {
                    s.web_cert = *c;
                    parts.push(format!("webbcertifikat ({})", c.label()));
                }
                for (value, field, what) in [
                    (service_dnssec_sign, &mut s.dnssec_sign, "DNSSEC-signering"),
                    (service_dnssec_broken, &mut s.dnssec_broken, "trasig signatur"),
                    (
                        service_dnssec_validate,
                        &mut s.dnssec_validate,
                        "DNSSEC-validering",
                    ),
                ] {
                    if let Some(v) = value {
                        *field = *v;
                        parts.push(format!("{what} {}", if *v { "på" } else { "av" }));
                    }
                }
                if let Some(x) = service_page {
                    s.page = x.clone();
                    parts.push("egen HTML till tjänsten".into());
                }
                if let Some(z) = service_zones {
                    s.zones = z.clone();
                    parts.push("tjänstens zoner".into());
                }
                if let Some(r) = service_records
                    && let Some(z) = s.zones.first_mut()
                {
                    z.records = r.clone();
                    parts.push("tjänstens poster".into());
                }
                if let Some(f) = service_forwarders {
                    s.forwarders = f
                        .iter()
                        .map(|a| a.trim().to_string())
                        .filter(|a| !a.is_empty())
                        .collect();
                    parts.push("tjänstens vidarebefordran".into());
                }
                if let Some(a) = service_listen {
                    s.listen = a.trim().to_string();
                    parts.push("tjänstens lyssnande adress".into());
                }
                if let Some(a) = service_dns64 {
                    s.dns64 = a.trim().to_string();
                    parts.push("DNS64".into());
                }
                if let Some(z) = zero_trust {
                    s.kind = ServiceKind::AccessGateway;
                    s.engine = ServiceEngine::Nginx;
                    s.zt = Some(Box::new(z));
                    parts.push("åtkomstgateway".into());
                }
                if waf_target {
                    if let Some(w) = service_waf {
                        s.kind = ServiceKind::Waf;
                        s.engine = ServiceEngine::Nginx;
                        s.waf = Some(w.clone());
                        parts.push("webbrandvägg".into());
                    }
                    if let Some(b) = service_backends {
                        s.backends = b
                            .iter()
                            .map(|x| Backend {
                                address: x.address.trim().to_string(),
                                port: x.port,
                            })
                            .collect();
                        parts.push("servrarna bakom webbrandväggen".into());
                    }
                }
                if balancer_fields {
                    if s.kind != ServiceKind::Balancer {
                        // Lastbalanserarfälten gör tjänsten till en lastbalanserare.
                        // En ny tjänst får HAProxy när ingen motor angavs.
                        if service_engine.is_none() && (created || !s.engine.suits(ServiceKind::Balancer)) {
                            s.engine = ServiceEngine::Haproxy;
                        }
                        s.kind = ServiceKind::Balancer;
                        parts.push("tjänsten blir en lastbalanserare".into());
                    }
                    if let Some(b) = service_backends {
                        s.backends = b
                            .iter()
                            .map(|x| Backend {
                                address: x.address.trim().to_string(),
                                port: x.port,
                            })
                            .collect();
                        parts.push("lastbalanserarens backends".into());
                    }
                    if let Some(a) = service_algorithm {
                        s.algorithm = *a;
                        parts.push(format!("lastbalanserarens algoritm ({})", a.label()));
                    }
                    if let Some(h) = service_health_check {
                        s.health_check = *h;
                        parts.push(format!("hälsokontroll {}", if *h { "på" } else { "av" }));
                    }
                }
                if vpn_fields {
                    if s.kind != ServiceKind::Vpn {
                        // VPN-fälten gör tjänsten till en VPN-gateway. En ny
                        // tjänst får WireGuard när ingen motor angavs.
                        if service_engine.is_none() && (created || !s.engine.suits(ServiceKind::Vpn)) {
                            s.engine = ServiceEngine::Wireguard;
                        }
                        s.kind = ServiceKind::Vpn;
                        parts.push("tjänsten blir en VPN-gateway".into());
                    }
                    if let Some(m) = service_vpn_mode {
                        s.vpn_mode = *m;
                        parts.push(format!("VPN-läget ({})", m.label()));
                    }
                    if let Some(a) = service_vpn_address {
                        s.vpn_address = a.trim().to_string();
                        parts.push("VPN-tunneladressen".into());
                    }
                    if let Some(nets) = service_vpn_networks {
                        s.vpn_networks = crate::vpn::clean_cidrs(nets);
                        parts.push("VPN-näten".into());
                    }
                    if let Some(g) = service_vpn_gateway {
                        s.vpn_gateway = g.trim().to_string();
                        parts.push("VPN-gatewayn".into());
                    }
                }
                if rpki_fields {
                    if s.kind != ServiceKind::Rpki {
                        s.kind = ServiceKind::Rpki;
                        s.engine = ServiceEngine::Stayrtr;
                        parts.push("tjänsten blir en RPKI-server".into());
                    }
                    if let Some(list) = service_roas {
                        s.roas = list.clone();
                        parts.push(format!("{} ROA:er", list.len()));
                    }
                    if *suggest_roas == Some(true) {
                        s.roas = suggested_roas.clone();
                        parts.push(format!("{} föreslagna ROA:er", suggested_roas.len()));
                    }
                }
                if radius_fields {
                    if s.kind != ServiceKind::Radius {
                        s.kind = ServiceKind::Radius;
                        s.engine = ServiceEngine::Freeradius;
                        parts.push("tjänsten blir en RADIUS-server".into());
                    }
                    if let Some(v) = service_radius_secret {
                        s.radius_secret = v.trim().to_string();
                        parts.push("delad hemlighet".into());
                    }
                    if let Some(a) = service_mac_accounts {
                        s.mac_accounts = a
                            .iter()
                            .map(|m| MacAccount {
                                mac: mac_normalized(&m.mac).unwrap_or_default(),
                                ..m.clone()
                            })
                            .collect();
                        parts.push("MAC-adresserna".into());
                    }
                    if let Some(a) = service_accounts {
                        s.accounts = a.clone();
                        parts.push("användarna".into());
                    }
                } else if ad_fields {
                    if s.kind != ServiceKind::DomainController {
                        s.kind = ServiceKind::DomainController;
                        s.engine = ServiceEngine::SambaAd;
                        parts.push("tjänsten blir en domänkontrollant".into());
                    }
                    let mut ad = crate::ad::config(s);
                    if let Some(v) = service_realm {
                        ad.realm = v.trim().to_ascii_lowercase();
                        parts.push("domännamnet".into());
                    }
                    if let Some(v) = service_netbios {
                        ad.netbios = v.trim().to_ascii_uppercase();
                        parts.push("NetBIOS-namnet".into());
                    }
                    if let Some(v) = service_admin_password {
                        ad.admin_password = v.clone();
                        parts.push("administratörens lösenord".into());
                    }
                    if let Some(v) = service_ous {
                        ad.ous = v.clone();
                        parts.push("organisationsenheterna".into());
                    }
                    s.ad = Some(Box::new(ad));
                    if let Some(a) = service_accounts {
                        s.accounts = a.clone();
                        parts.push("användarna".into());
                    }
                    if let Some(g) = service_groups {
                        s.groups = g.clone();
                        parts.push("grupperna".into());
                    }
                    if let Some(v) = service_shares {
                        s.shares = v.clone();
                        parts.push("utdelningarna".into());
                    }
                    if let Some(v) = service_forwarders {
                        s.forwarders = v.clone();
                        parts.push("vidarebefordran".into());
                    }
                    if let Some(nets) = service_allowed_networks {
                        s.allowed_networks = nets.clone();
                        parts.push("tillåtna nät".into());
                    }
                } else if files_fields {
                    if s.kind != ServiceKind::Fileserver {
                        s.kind = ServiceKind::Fileserver;
                        s.engine = ServiceEngine::Samba;
                        parts.push("tjänsten blir en filserver".into());
                    }
                    if let Some(v) = service_ad_realm {
                        s.ad_realm = v.trim().to_ascii_lowercase();
                        parts.push("domänen".into());
                    }
                    if let Some(v) = service_shares {
                        s.shares = v.clone();
                        parts.push("utdelningarna".into());
                    }
                    if let Some(a) = service_accounts {
                        s.accounts = a.clone();
                        parts.push("användarna".into());
                    }
                    if let Some(nets) = service_allowed_networks {
                        s.allowed_networks = nets
                            .iter()
                            .map(|n| n.trim().to_string())
                            .filter(|n| !n.is_empty())
                            .collect();
                        parts.push("tillåtna nät".into());
                    }
                } else if ldap_fields {
                    if s.kind != ServiceKind::Ldap {
                        s.kind = ServiceKind::Ldap;
                        s.engine = ServiceEngine::Slapd;
                        parts.push("tjänsten blir en katalogserver".into());
                    }
                    if let Some(d) = service_base_dn {
                        s.base_dn = d.trim().to_string();
                        parts.push("bas-DN".into());
                    }
                    if let Some(g) = service_groups {
                        s.groups = g.clone();
                        parts.push("grupperna".into());
                    }
                    if let Some(a) = service_accounts {
                        s.accounts = a.clone();
                        parts.push("användarna".into());
                    }
                } else if mail_fields {
                    if s.kind != ServiceKind::Mail {
                        s.kind = ServiceKind::Mail;
                        s.engine = ServiceEngine::Postfix;
                        parts.push("tjänsten blir en e-postserver".into());
                    }
                    if let Some(d) = service_mail_domain {
                        s.mail_domain = d.trim().to_ascii_lowercase();
                        parts.push("e-postdomänen".into());
                    }
                    if let Some(a) = service_accounts {
                        s.accounts = a.clone();
                        parts.push("brevlådorna".into());
                    }
                }
                if db_fields {
                    if s.kind != ServiceKind::Database {
                        // Databasfälten gör tjänsten till en databasserver.
                        // En ny tjänst får PostgreSQL när ingen motor angavs.
                        if service_engine.is_none() && (created || !s.engine.suits(ServiceKind::Database)) {
                            s.engine = ServiceEngine::Postgres;
                        }
                        s.kind = ServiceKind::Database;
                        parts.push("tjänsten blir en databasserver".into());
                    }
                    if let Some(d) = service_database {
                        s.database = d.trim().to_string();
                        parts.push("databasens namn".into());
                    }
                    if let Some(u) = service_db_user {
                        s.db_user = u.trim().to_string();
                        parts.push("databasens användare".into());
                    }
                    if let Some(p) = service_db_password {
                        s.db_password = p.to_string();
                        parts.push("databasens lösenord".into());
                    }
                    if let Some(nets) = service_allowed_networks {
                        s.allowed_networks = nets
                            .iter()
                            .map(|n| n.trim().to_string())
                            .filter(|n| !n.is_empty())
                            .collect();
                        parts.push("databasens tillåtna nät".into());
                    }
                    if let Some(q) = service_sql {
                        s.sql = q.to_string();
                        parts.push("databasens SQL".into());
                    }
                }
                // En ny filserver eller e-postserver får en egen mapp för sina data.
                if let Some(s) = n.ns.services.first_mut()
                    && !had_data
                    && crate::svcdata::kind(s).is_some()
                    && s.data_id.is_empty()
                {
                    s.data_id = crate::svcdata::new_id();
                }
            }
            if let Some(n) = t.node_mut(id) {
                if let Some(g) = service_ring_group {
                    let g = g.trim();
                    if !(g.is_empty() || crate::voip::number_ok(g)) {
                        bail!("Ringgruppens nummer ska vara 2 till 8 siffror.");
                    }
                    if !n.creates_netns() {
                        bail!("service_ring_group gäller en dator med telefonväxel.");
                    }
                    if !crate::voip::is_pbx(n) {
                        n.ns.services.insert(
                            0,
                            Service {
                                kind: ServiceKind::Pbx,
                                engine: ServiceEngine::Asterisk,
                                ..Service::default()
                            },
                        );
                        parts.push("tjänsten blir en telefonväxel".into());
                    }
                    if let Some(s) = n.ns.services.iter_mut().find(|s| s.kind == ServiceKind::Pbx) {
                        s.ring_group = g.to_string();
                        parts.push("ringgruppen".into());
                    }
                }
                if let Some(number) = phone_number.as_deref().map(str::trim) {
                    if number.is_empty() {
                        n.ns.phone = None;
                        if n.appliance == crate::model::Appliance::Iptelefon {
                            n.appliance = crate::model::Appliance::None;
                        }
                        parts.push("ingen telefon".into());
                    } else {
                        if !crate::voip::number_ok(number) {
                            bail!("Numret ska vara 2 till 8 siffror.");
                        }
                        if n.kind != NodeKind::Pc {
                            bail!("En IP-telefon är en dator (Pc), inte {}.", n.kind.label());
                        }
                        n.ns.phone.get_or_insert_default().number = number.to_string();
                        if n.appliance.is_none() {
                            n.appliance = crate::model::Appliance::Iptelefon;
                        }
                        parts.push(format!("telefonnummer {number}"));
                    }
                }
                if phone_name.is_some() || phone_password.is_some() || phone_pbx.is_some() {
                    let Some(p) = &mut n.ns.phone else {
                        bail!("Enheten är ingen IP-telefon. Sätt phone_number först.");
                    };
                    if let Some(v) = phone_name {
                        p.name = crate::voip::display_name(v);
                        parts.push("telefonens namn".into());
                    }
                    if let Some(v) = phone_password {
                        if !(v.is_empty() || crate::voip::password_ok(v)) {
                            bail!("SIP-lösenordet får bara ha bokstäver, siffror och . _ - (högst 32).");
                        }
                        p.password = v.to_string();
                        parts.push("SIP-lösenordet".into());
                    }
                    if let Some(v) = phone_pbx {
                        p.pbx = v.trim().to_string();
                        parts.push("växeln".into());
                    }
                }
            }
            if let Some(n) = t.node_mut(id) {
                if mqtt_service {
                    if !n.creates_netns() {
                        bail!("En MQTT-mäklare är en dator med egen namnrymd.");
                    }
                    if crate::iot::broker_service(n).is_none() {
                        n.ns.services.insert(
                            0,
                            Service {
                                kind: ServiceKind::Mqtt,
                                engine: ServiceEngine::Mosquitto,
                                https: service_https.unwrap_or(true),
                                ..Service::default()
                            },
                        );
                        parts.push("tjänsten blir en MQTT-mäklare".into());
                    }
                    if let Some(s) = n.ns.services.iter_mut().find(|s| s.kind == ServiceKind::Mqtt) {
                        if let Some(a) = service_accounts {
                            if let Some(x) = a.iter().find(|x| !crate::iot::user_ok(x.name.trim())) {
                                bail!("\"{}\" är inget giltigt användarnamn.", x.name.trim());
                            }
                            s.accounts = a.clone();
                            parts.push("mäklarens användare".into());
                        }
                        if let Some(v) = mqtt_anonymous {
                            s.mqtt_anonymous = *v;
                            parts.push("anonyma anslutningar".into());
                        }
                        if let Some(v) = mqtt_acl {
                            s.mqtt_acl = v.clone();
                            parts.push("ACL".into());
                        }
                        if let Some(v) = mqtt_rules {
                            s.mqtt_rules = v.clone();
                            parts.push("reglerna".into());
                        }
                    }
                }
                parts.extend(
                    crate::modbus::apply_settings(
                        n,
                        zone.as_deref(),
                        plc.as_ref(),
                        hmi.as_ref(),
                        modbus_filter.as_ref(),
                    )
                    .map_err(anyhow::Error::msg)?
                    .into_iter()
                    .map(String::from),
                );
                if let Some(word) = iot_kind.as_deref().map(str::trim) {
                    if word.is_empty() {
                        n.ns.iot = None;
                        if matches!(n.appliance, Appliance::Sensor | Appliance::Styrdon) {
                            n.appliance = Appliance::None;
                        }
                        parts.push("ingen IoT-enhet".into());
                    } else {
                        let Some(kind) = crate::iot::IotKind::from_word(word) else {
                            bail!("Okänt slag av IoT-enhet: {word}.");
                        };
                        if n.kind != NodeKind::Pc {
                            bail!("En IoT-enhet är en dator (Pc), inte {}.", n.kind.label());
                        }
                        n.ns.iot.get_or_insert_default().kind = kind;
                        if n.appliance.is_none()
                            || matches!(n.appliance, Appliance::Sensor | Appliance::Styrdon)
                        {
                            n.appliance = if kind.is_sensor() {
                                Appliance::Sensor
                            } else {
                                Appliance::Styrdon
                            };
                        }
                        parts.push(format!("IoT-enheten {}", kind.label()));
                    }
                }
                if iot_broker.is_some()
                    || iot_user.is_some()
                    || iot_password.is_some()
                    || iot_topic.is_some()
                    || iot_interval.is_some()
                {
                    let Some(c) = &mut n.ns.iot else {
                        bail!("Enheten är ingen IoT-enhet. Sätt iot_kind först.");
                    };
                    if let Some(v) = iot_broker {
                        c.broker = v.trim().to_string();
                        parts.push("mäklaren".into());
                    }
                    if let Some(v) = iot_user {
                        let v = v.trim();
                        if !(v.is_empty() || crate::iot::user_ok(v)) {
                            bail!("\"{v}\" är inget giltigt användarnamn.");
                        }
                        c.user = v.to_string();
                        parts.push("användaren".into());
                    }
                    if let Some(v) = iot_password {
                        if !crate::iot::password_ok(v) {
                            bail!("Lösenordet får vara högst 64 tecken utan styrtecken.");
                        }
                        c.password = v.clone();
                        parts.push("MQTT-lösenordet".into());
                    }
                    if let Some(v) = iot_topic {
                        c.topic = v.trim().to_string();
                        parts.push("ämnet".into());
                    }
                    if let Some(v) = iot_interval {
                        c.interval = (*v).min(crate::iot::INTERVAL_MAX);
                        parts.push("intervallet".into());
                    }
                }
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

/// Kontrollerar en kontolista (brevlådor eller användare). Lösenordet
/// skrivs aldrig ut i felmeddelandet.
/// Prövar domänkontrollantens fält innan något ändras.
fn check_domain(
    realm: Option<&str>,
    netbios: Option<&str>,
    admin: Option<&str>,
    accounts: Option<&[Account]>,
    groups: Option<&[LdapGroup]>,
    ous: Option<&[LdapGroup]>,
    shares: Option<&[Share]>,
) -> anyhow::Result<()> {
    use crate::ad;
    if let Some(r) = realm.map(|r| r.trim().to_ascii_lowercase())
        && !r.is_empty()
        && !ad::realm_ok(&r)
    {
        anyhow::bail!("\"{r}\" är inget giltigt domännamn (t.ex. labb.test).");
    }
    if let Some(n) = netbios.map(|n| n.trim().to_ascii_uppercase())
        && !n.is_empty()
        && !ad::netbios_ok(&n)
    {
        anyhow::bail!("NetBIOS-namnet \"{n}\" är inte giltigt (högst 15 tecken: A-Z, 0-9 och -).");
    }
    if let Some(p) = admin
        && !p.is_empty()
        && let Some(why) = ad::password_problem("administrator", p)
    {
        anyhow::bail!("Administratörens lösenord godtas inte av domänen: {why}.");
    }
    let accounts = accounts.unwrap_or_default();
    if accounts.len() > ad::MAX_USERS {
        anyhow::bail!("Högst {} användare.", ad::MAX_USERS);
    }
    for (i, a) in accounts.iter().enumerate() {
        let name = a.name.trim();
        if !ad::name_ok(name) {
            anyhow::bail!("\"{name}\" går inte att använda som användarnamn i en domän.");
        }
        if accounts[..i].iter().any(|b| b.name.trim() == name) {
            anyhow::bail!("Kontot \"{name}\" finns två gånger.");
        }
        if !a.password.is_empty()
            && let Some(why) = ad::password_problem(name, &a.password)
        {
            anyhow::bail!("Lösenordet för \"{name}\" godtas inte av domänen: {why}.");
        }
    }
    for (list, max) in [(groups, ad::MAX_GROUPS), (ous, ad::MAX_OUS)] {
        let list = list.unwrap_or_default();
        if list.len() > max {
            anyhow::bail!("Högst {max} grupper eller enheter.");
        }
        if let Some(g) = list.iter().find(|g| !ad::name_ok(g.name.trim())) {
            anyhow::bail!("\"{}\" går inte att använda som namn i en domän.", g.name.trim());
        }
    }
    if let Some(sh) = shares
        .unwrap_or_default()
        .iter()
        .find(|sh| !crate::fileserver::share_ok(sh.name.trim()))
    {
        anyhow::bail!(
            "\"{}\" är inget giltigt utdelningsnamn (gemener, siffror, - och _).",
            sh.name.trim()
        );
    }
    Ok(())
}

fn check_accounts(accounts: &[Account]) -> anyhow::Result<()> {
    if accounts.len() > crate::mail::MAX_ACCOUNTS {
        anyhow::bail!("Högst {} konton.", crate::mail::MAX_ACCOUNTS);
    }
    for (i, a) in accounts.iter().enumerate() {
        let name = a.name.trim();
        if a.vlan.is_some_and(|v| !crate::nac::vlan_ok(v)) {
            anyhow::bail!("VLAN-id är ogiltigt (1-4094).");
        }
        if !crate::mail::account_ok(name) {
            anyhow::bail!(
                "\"{name}\" är inget giltigt kontonamn (gemener, siffror och . _ -, högst 32 tecken)."
            );
        }
        if accounts[..i].iter().any(|b| b.name.trim() == name) {
            anyhow::bail!("Kontot \"{name}\" finns två gånger.");
        }
        if !a.password.is_empty() && !crate::postgres::password_ok(&a.password) {
            anyhow::bail!("Lösenordet för \"{name}\" får inte innehålla styrtecken (högst 128 tecken).");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- JSON för svaren

fn node_name(t: &Topology, id: NodeId) -> String {
    t.node(id)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| format!("#{id}"))
}

/// Kontrollerar VRF-fälten i `set_device`.
fn check_vrf_edit(
    n: &crate::model::Node,
    vrfs: Option<&[String]>,
    routing: Option<&[crate::vrf::VrfRouting]>,
    routes: Option<&[crate::model::Route]>,
) -> anyhow::Result<()> {
    use anyhow::{anyhow, bail};
    if vrfs.is_none() && routing.is_none() && routes.is_none() {
        return Ok(());
    }
    if !n.creates_netns() {
        bail!(
            "VRF gäller en dator, router eller värd med egen namnrymd, inte {}.",
            n.kind.label()
        );
    }
    let names: Vec<&str> = match vrfs {
        Some(list) => list.iter().map(|x| x.trim()).collect(),
        None => n.ns.vrfs.iter().map(|v| v.name.as_str()).collect(),
    };
    for (i, name) in names.iter().enumerate() {
        if let Err(e) = crate::vrf::check_name(name) {
            bail!("{e}");
        }
        if names[..i].contains(name) {
            bail!("VRF:en {name} står två gånger.");
        }
    }
    let known = |vrf: &str| {
        if names.contains(&vrf) {
            Ok(())
        } else {
            Err(anyhow!("Det finns ingen VRF som heter \"{vrf}\"."))
        }
    };
    for x in routing.unwrap_or_default() {
        known(&x.vrf)?;
        for i in x.ospf.iter().flat_map(|o| &o.ifaces) {
            if !crate::frr::iface_name_ok(i.iface.trim()) || crate::frr::area_of(&i.area).is_none() {
                bail!(
                    "OSPF-gränssnittet \"{}\" eller dess area går inte att tolka.",
                    i.iface
                );
            }
        }
        if let Some(b) = &x.bgp {
            if b.asn == 0 {
                bail!("AS-numret måste vara 1 eller större.");
            }
            for p in &b.neighbors {
                if crate::frr::bgp_address(&p.address).is_none() || p.remote_as == 0 {
                    bail!(
                        "BGP-grannen \"{}\" behöver en IP-adress och ett AS-nummer från 1.",
                        p.address
                    );
                }
                if let Some(e) = crate::bgppol::problems(p).first() {
                    bail!("BGP-grannen {}: {e}.", p.address);
                }
            }
        }
    }
    for r in routes.unwrap_or_default() {
        if r.vrf.is_empty() {
            bail!("vrf_routes är rutter i VRF:er: ange vrf i varje rutt.");
        }
        known(&r.vrf)?;
        let dest = r.dest.trim();
        if dest != "default"
            && crate::frr::prefix_of(dest).is_none()
            && crate::frr::prefix6_of(dest).is_none()
        {
            bail!("Målet \"{dest}\" går inte att tolka (default eller t.ex. 10.1.0.0/24).");
        }
        let via = r.via.trim();
        if !via.is_empty() && via.parse::<std::net::IpAddr>().is_err() {
            bail!("Nästa hopp \"{via}\" är ingen IP-adress.");
        }
        if via.is_empty() && r.dev.trim().is_empty() {
            bail!("Rutten till {dest} behöver via eller dev.");
        }
    }
    Ok(())
}

/// En routingtabell som JSON (för `Request::Routes`).
pub fn routes_json(routes: &[crate::inspect::RouteEntry]) -> serde_json::Value {
    serde_json::json!(
        routes
            .iter()
            .map(|r| serde_json::json!({
                "dst": r.dst, "via": r.via, "dev": r.dev, "src": r.src,
                "proto": r.proto, "source": r.source(), "metric": r.metric,
                "vrf": if r.table == "main" { "" } else { r.table.as_str() },
            }))
            .collect::<Vec<_>>()
    )
}

/// En MAC-adresstabell som JSON (för `Request::MacTable`).
pub fn fdb_json(fdb: &[crate::inspect::FdbEntry]) -> serde_json::Value {
    use crate::inspect::FdbKind;
    serde_json::json!(
        fdb.iter()
            .map(|e| serde_json::json!({
                "mac": e.mac, "vlan": e.vlan, "port": e.port, "age_secs": e.age_secs,
                "type": match e.kind { FdbKind::Dynamic => "dynamic", FdbKind::Static => "static", FdbKind::Local => "local" },
            }))
            .collect::<Vec<_>>()
    )
}

/// En ARP-tabell som JSON (för `Request::Neighbors`).
pub fn neigh_json(neigh: &[crate::inspect::NeighEntry]) -> serde_json::Value {
    serde_json::json!(
        neigh
            .iter()
            .map(|n| serde_json::json!({"ip": n.ip, "mac": n.mac, "dev": n.dev, "state": n.state}))
            .collect::<Vec<_>>()
    )
}

/// Ett fynd som JSON. `certainty` är `verified` (syns i modellen eller i det
/// avlästa nätet) eller `hypothesis` (en rimlig förklaring som inte går att bevisa).
pub fn finding_json(t: &Topology, f: &crate::pathtrace::Finding) -> serde_json::Value {
    use crate::pathtrace::Certainty;
    serde_json::json!({
        "certainty": match f.certainty { Certainty::Verified => "verified", Certainty::Hypothesis => "hypothesis" },
        "problem": format!("{:?}", f.problem),
        "device": f.node.map(|n| node_name(t, n)),
        "link": f.link.and_then(|l| t.link(l)).map(|l| format!("{} - {}", node_name(t, l.a.node), node_name(t, l.b.node))),
        "message": f.message,
        "evidence": f.evidence,
        "fix_text": f.fix_text,
        "fix": f.fix,
    })
}

/// En väg som JSON (för `Request::Trace`).
pub fn trace_json(t: &Topology, tr: &crate::pathtrace::Trace) -> serde_json::Value {
    use crate::pathtrace::Outcome;
    serde_json::json!({
        "from": node_name(t, tr.from),
        "to_ip": tr.to_ip,
        "to_device": tr.to_node.map(|n| node_name(t, n)),
        "reached": tr.outcome == Outcome::Reached,
        "stopped_at": match tr.outcome { Outcome::Stopped { at } => Some(node_name(t, at)), Outcome::Reached => None },
        "live": tr.live,
        "hops": tr.hops.iter().map(|h| serde_json::json!({
            "device": node_name(t, h.node), "in_iface": h.in_iface, "out_iface": h.out_iface, "note": h.note,
        })).collect::<Vec<_>>(),
        "findings": tr.findings.iter().map(|f| finding_json(t, f)).collect::<Vec<_>>(),
    })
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
    let bad =
        || anyhow::anyhow!("\"{s}\" är ingen adress med prefix (t.ex. 10.0.0.5/24 eller fd00:10::5/64).");
    let (ip, len) = s.split_once('/').ok_or_else(bad)?;
    let ip: std::net::IpAddr = ip.parse().map_err(|_| bad())?;
    let len: u8 = len.parse().map_err(|_| bad())?;
    if len > if ip.is_ipv4() { 32 } else { 128 } {
        return Err(bad());
    }
    Ok(())
}

/// `set_acl` med `ipv6`: en IPv6-lista.
fn set_acl6(
    t: &mut Topology,
    device: &str,
    name: &str,
    entries: Option<&[String]>,
) -> anyhow::Result<String> {
    use anyhow::{anyhow, bail};
    let id = find_ns_node(t, device)?;
    let name = name.trim();
    if !crate::acl::name_ok(name) || crate::acl::number_kind(name).is_some() {
        bail!(
            "\"{name}\" är inget giltigt namn på en IPv6-access-lista (bokstäver, siffror, _ - ., inte bara siffror)."
        );
    }
    let n = t.node_mut(id).ok_or_else(|| anyhow!("Enheten finns inte."))?;
    let at = n.ns.acls6.iter().position(|a| a.name == name);
    let Some(lines) = entries else {
        let Some(at) = at else {
            bail!("Det finns ingen IPv6-access-lista som heter {name}.");
        };
        n.ns.acls6.remove(at);
        return Ok(format!("IPv6-access-listan {name} borttagen"));
    };
    let mut list = crate::acl::v6::Acl6 {
        name: name.to_string(),
        entries: Vec::new(),
    };
    for line in lines.iter().filter(|l| !l.trim().is_empty()) {
        let entry = crate::acl::v6::parse_entry(line).map_err(|e| anyhow!("{}: {e}", line.trim()))?;
        list.insert(entry).map_err(anyhow::Error::msg)?;
    }
    let rows = list.entries.len();
    match at {
        Some(at) => n.ns.acls6[at] = list,
        None => n.ns.acls6.push(list),
    }
    Ok(format!("IPv6-access-listan {name} har {rows} rader"))
}

/// En nod som har en egen namnrymd (och därmed rutter och tjänster).
fn find_ns_node(t: &Topology, name: &str) -> anyhow::Result<NodeId> {
    let id = find_node(t, name)?;
    if !matches!(
        t.node(id).map(|n| n.kind),
        Some(NodeKind::Pc | NodeKind::Router | NodeKind::Host)
    ) {
        anyhow::bail!("{name} är ingen dator, router eller värd.");
    }
    Ok(id)
}

/// Som [`find_end`], men tar också ett bonds namn (`bond3`).
pub(crate) fn iface_end(t: &Topology, node: NodeId, iface: &str) -> anyhow::Result<(LinkId, bool)> {
    let whole = bond::all_parts(t)
        .into_iter()
        .map(|x| x.1)
        .find(|p| p.node == node && bond::iface_name(t, node, p.primary()) == iface.trim());
    match whole {
        Some(p) => Ok((p.primary(), t.link(p.primary()).is_some_and(|l| l.a.node == node))),
        None => find_end(t, node, iface),
    }
}

/// Hittar kabeländen att ändra för `iface` på enheten. För VM och befintliga
/// gränssnitt (som bara har ett gränssnitt) bor inställningarna på andra änden.
/// Returnerar (länk, är a-sidan).
fn cipher_of(name: &str) -> anyhow::Result<crate::macsec::Cipher> {
    crate::macsec::Cipher::ALL
        .into_iter()
        .find(|c| c.name().eq_ignore_ascii_case(name.trim()))
        .ok_or_else(|| anyhow::anyhow!("Okänt chiffer \"{name}\": gcm-aes-128 eller gcm-aes-256."))
}

/// Är länkens trådlösa nät skyddat med en delad nyckel (inte Enterprise)?
fn shared_key_network(t: &Topology, lid: LinkId) -> bool {
    let Some(l) = t.link(lid) else { return true };
    let login = l.a.iface.wifi.as_ref().or(l.b.iface.wifi.as_ref());
    let ssid = login.map_or("", |w| w.ssid.as_str());
    [l.a.node, l.b.node]
        .into_iter()
        .find_map(|n| t.node(n)?.ns.ap.as_ref())
        .and_then(|c| c.net(ssid))
        .is_none_or(|n| n.security.shared_key())
}

pub(crate) fn find_end(t: &Topology, node: NodeId, iface: &str) -> anyhow::Result<(LinkId, bool)> {
    let n = t.node(node).unwrap();
    let iface = iface.trim();
    let mut have = Vec::new();
    for l in t.links_of(node) {
        let (mine, _) = l.ends_for(node).unwrap();
        have.push(mine.iface.name.clone());
        if mine.iface.name == iface {
            let mine_is_a = l.a.node == node;
            // Andra änden äger inställningarna när den här är en VM/ett kort.
            // Ett nätverkssystems portar har sina egna adresser.
            let target_is_a = if n.kind.is_single_iface() && n.system().is_none() {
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
        NodeKind::Pc | NodeKind::Container | NodeKind::Vm | NodeKind::Azure | NodeKind::Aws => 2,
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
/// `curl` av en http- eller https-adress, `dig`, `tcpdump` med `-c` högst 50, `cat /proc/sys/net/...`, `sysctl net....` utan `-w`.
/// Returnerar argv om det är tillåtet, annars ett fel som förklarar varför.
pub fn diag_allowed(command: &str) -> Result<Vec<String>, String> {
    let argv = shell_words::split(command).map_err(|e| format!("Kommandot gick inte att tolka: {e}."))?;
    let Some(prog) = argv.first() else {
        return Err("Kommandot är tomt.".into());
    };
    if prog == "curl" {
        return diag_curl(&argv[1..]);
    }
    for a in &argv {
        if !safe_word(a.strip_prefix('@').filter(|_| prog == "dig").unwrap_or(a)) {
            return Err(format!(
                "\"{a}\" innehåller tecken som inte är tillåtna (skalsyntax som ; | & > $ och citattecken kan inte användas)."
            ));
        }
    }
    let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
    let ok = match prog.as_str() {
        "ping" => diag_ping(&args),
        "dig" => diag_dig(&args),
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
            "Kommandot \"{other}\" är inte tillåtet. Tillåtet: ping, curl (hämta en sida), dig, traceroute, tracepath, ip (visa), bridge (visa), ovs-vsctl show/list-br/list-ports, ovs-appctl fdb/show, nft list, tcpdump -c, cat /proc/sys/net/..., sysctl net....",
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

/// Hämtar en sida. Kommandot byggs här, så att inget annat än flaggorna nedan
/// kommer med: inga filer, inga andra protokoll, inga omdirigeringar.
fn diag_curl(args: &[String]) -> Result<Vec<String>, String> {
    let usage = "curl får bara hämta en http- eller https-adress, t.ex. `curl -i http://10.0.0.2/` (flaggor: -s, -S, -i, -I, -k, -v, -m SEKUNDER).";
    let mut out: Vec<String> = ["curl", "-q", "-sS", "--noproxy", "*", "--proto", "=http,https"]
        .map(String::from)
        .to_vec();
    let mut seconds = 10;
    let mut url = None;
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        match a {
            "-s" | "-S" | "-sS" => {}
            "-i" | "-I" | "-k" | "-v" => out.push(a.into()),
            "-m" | "--max-time" => {
                seconds = num_in(it.next().unwrap_or(""), 1, 20, "Tiden efter -m")?;
            }
            u if url.is_none() && web_address(u) => url = Some(u),
            _ => return Err(usage.into()),
        }
    }
    let url = url.ok_or(usage)?;
    out.extend(["--max-time".into(), seconds.to_string(), "-g".into(), url.into()]);
    Ok(out)
}

fn web_address(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("http://").or_else(|| u.strip_prefix("https://")) else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host_ok = !host.is_empty()
        && !host.starts_with(['-', ':'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c));
    host_ok
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/=?%+~,:".contains(c))
}

/// `dig [@server] namn [typ] [+short]`.
fn diag_dig(args: &[&str]) -> Result<(), String> {
    let mut names = 0;
    for a in args {
        match *a {
            "+short" | "-4" | "-6" => {}
            a if a.strip_prefix('@').unwrap_or(a).is_empty() || !word(a.strip_prefix('@').unwrap_or(a)) => {
                return Err("dig får bara köras som `dig [@SERVER] NAMN [TYP] [+short]`.".into());
            }
            a if a.starts_with('@') => {}
            _ => names += 1,
        }
    }
    if names == 0 || names > 2 {
        return Err("dig behöver ett namn, t.ex. `dig @10.0.0.53 www.labb.lan`.".into());
    }
    Ok(())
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

/// Vem som frågar.
#[derive(Clone, Debug)]
pub enum Origin {
    /// `natlabb mcp` över socketen: reglerna under "Koppla en AI" gäller.
    /// Programmet lägger ritningens hemligheter i listan så att de kan
    /// strykas ur svaret.
    External(Arc<Mutex<Vec<String>>>),
    /// Assistenten i programmet. Programmet lägger ritningens hemligheter i
    /// listan så att de kan strykas ur svaret.
    Assistant(Arc<Mutex<Vec<String>>>),
}

/// En förfrågan som väntar på svar från programmet.
pub struct Pending {
    pub request: Request,
    pub origin: Origin,
    tx: Sender<Response>,
}

impl Pending {
    /// En förfrågan inifrån programmet; svaret kommer på mottagaren.
    pub fn new(request: Request, origin: Origin) -> (Pending, Receiver<Response>) {
        let (tx, rx) = mpsc::channel();
        (Pending { request, origin, tx }, rx)
    }

    /// Skickar svaret till klienten. Kan anropas senare (t.ex. när ett bygge är klart).
    pub fn reply(self, r: Response) {
        let _ = self.tx.send(r);
    }
}

impl ControlServer {
    /// Skapar socketen (rättigheter 0600, katalogen 0700) och börjar lyssna.
    /// Fel om ett annat Nätlabb redan lyssnar.
    pub fn start() -> anyhow::Result<ControlServer> {
        Self::start_with(Limits::default())
    }

    /// Som `start` men med egna gränser (för tester).
    pub fn start_with(limits: Limits) -> anyhow::Result<ControlServer> {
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
                // Katalogen får inte vara någon annans (t.ex. i /tmp) eller en länk.
                let md = std::fs::symlink_metadata(dir)?;
                // SAFETY: geteuid har inga förutsättningar.
                if !md.is_dir() || md.uid() != unsafe { libc::geteuid() } {
                    anyhow::bail!(
                        "{} ägs inte av dig eller är inte en vanlig katalog.",
                        dir.display()
                    );
                }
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
        // umask 0177 under bind: socketen blir 0600 direkt, utan ett ögonblick med öppnare rättigheter.
        // SAFETY: umask har inga förutsättningar.
        let old_mask = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(&path);
        // SAFETY: som ovan.
        unsafe { libc::umask(old_mask) };
        let listener = bound.with_context(|| format!("kunde inte lyssna på {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let (tx, rx) = mpsc::channel::<Pending>();
        let clients = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (c2, s2) = (clients.clone(), stop.clone());
        let masker = Arc::new(mask::Masker::default());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if s2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = conn else { continue };
                // Platsen reserveras här, inte i klienttråden, så att en flod av
                // anslutningar inte hinner förbi gränsen.
                if c2.fetch_add(1, Ordering::SeqCst) >= limits.max_clients {
                    c2.fetch_sub(1, Ordering::SeqCst);
                    refuse_client(
                        stream,
                        format!(
                            "För många anslutna klienter (högst {}). Försök igen om en stund.",
                            limits.max_clients
                        ),
                    );
                    continue;
                }
                let (tx, guard) = (tx.clone(), ClientSlot(c2.clone()));
                let masker = masker.clone();
                std::thread::spawn(move || {
                    let _slot = guard;
                    let _ = stream.set_read_timeout(Some(limits.read_timeout));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    serve_client(stream, tx, limits.max_request_bytes, &masker);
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

/// Gränserna för socketservern: ingen enskild klient ska kunna fylla minnet,
/// ockupera alla trådar eller hålla en anslutning öppen för alltid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Längsta förfrågan (en JSON-rad, utan radbrytningen).
    pub max_request_bytes: usize,
    /// Flest samtidiga klienter; fler nekas med ett felsvar.
    pub max_clients: usize,
    /// Längsta tiden en klient får vara tyst innan en förfrågan (eller mitt i en).
    pub read_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_request_bytes: 1024 * 1024,
            max_clients: 4,
            read_timeout: Duration::from_secs(60),
        }
    }
}

/// Räknar ner antalet klienter när klienttråden slutar, även vid panik.
struct ClientSlot(Arc<AtomicUsize>);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn error_reply(message: impl Into<String>) -> Response {
    Response {
        ok: false,
        message: message.into(),
        data: serde_json::Value::Null,
    }
}

fn write_reply(out: &mut UnixStream, r: &Response) -> bool {
    let Ok(mut s) = serde_json::to_string(r) else {
        return false;
    };
    s.push('\n');
    out.write_all(s.as_bytes()).and_then(|_| out.flush()).is_ok()
}

/// Svarar en avvisad klient med ett felsvar och stänger.
fn refuse_client(mut stream: UnixStream, message: String) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    write_reply(&mut stream, &error_reply(message));
}

enum Req {
    Eof,
    Line(Vec<u8>),
    TooBig,
}

/// Läser en rad men aldrig mer än `max` byte (plus radbrytningen).
fn read_request(reader: &mut BufReader<UnixStream>, max: usize) -> std::io::Result<Req> {
    use std::io::Read;
    let mut buf = Vec::new();
    let n = reader.by_ref().take(max as u64 + 1).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(Req::Eof);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    } else if buf.len() > max {
        return Ok(Req::TooBig);
    }
    Ok(Req::Line(buf))
}

fn serve_client(stream: UnixStream, tx: Sender<Pending>, max_request: usize, masker: &mask::Masker) {
    let Ok(mut out) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);
    loop {
        let line = match read_request(&mut reader, max_request) {
            Ok(Req::Eof) => return,
            Ok(Req::Line(l)) => l,
            Ok(Req::TooBig) => {
                // Resten av raden går inte att hoppa över på ett säkert sätt: svara och stäng.
                write_reply(
                    &mut out,
                    &error_reply(format!("Förfrågan är för stor (högst {max_request} byte).")),
                );
                return;
            }
            Err(e) => {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    write_reply(
                        &mut out,
                        &error_reply("Ingen förfrågan kom i tid; anslutningen stängs."),
                    );
                }
                return;
            }
        };
        let Ok(line) = String::from_utf8(line) else {
            if !write_reply(&mut out, &error_reply("Ogiltig förfrågan: inte UTF-8.")) {
                return;
            }
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(&line) {
            Err(e) => error_reply(format!("Ogiltig förfrågan: {e}")),
            Ok(request) => forward(&tx, request, masker),
        };
        if !write_reply(&mut out, &resp) {
            return;
        }
    }
}

/// Skickar förfrågan till programmet. Allt som går tillbaka till klienten
/// rensas från hemligheter; utan sekretessregler skickas ingenting.
fn forward(tx: &Sender<Pending>, request: Request, masker: &mask::Masker) -> Response {
    let redactor = match endpoint::redactor() {
        Ok(r) => r,
        Err(e) => return error_reply(format!("Sekretessreglerna går inte att läsa: {e}")),
    };
    let found = Arc::new(Mutex::new(Vec::new()));
    let (rtx, rrx) = mpsc::channel();
    let p = Pending {
        request,
        origin: Origin::External(found.clone()),
        tx: rtx,
    };
    if tx.send(p).is_err() {
        return error_reply("Nätlabb håller på att stängas.");
    }
    let mut r = rrx
        .recv()
        .unwrap_or_else(|_| error_reply("Programmet svarade inte på förfrågan."));
    let found = std::mem::take(&mut *found.lock().unwrap_or_else(|e| e.into_inner()));
    match masker.response(&mut r, found, &redactor) {
        Ok(()) => r,
        Err(_) => error_reply("Svaret gick inte att rensa från hemligheter."),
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

fn bond_mode(mode: &str) -> anyhow::Result<Option<BondMode>> {
    Ok(match mode.trim() {
        "lacp" => Some(BondMode::Lacp),
        "active-backup" => Some(BondMode::ActiveBackup),
        "off" => None,
        other => anyhow::bail!("Okänt läge \"{other}\": välj lacp, active-backup eller off."),
    })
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

    #[test]
    fn domanens_falt_satts_och_felaktiga_nekas() {
        let mut t = Topology::default();
        t.add_appliance(Appliance::Domankontrollant, [0.0, 0.0]);
        let name = t.nodes[0].name.clone();
        let set = |t: &mut Topology, key: &str, value: &str| {
            apply(t, json!({"op": "set_device", "name": name.clone(), key: value}))
        };
        set(&mut t, "service_realm", "skolan.test").unwrap();
        set(&mut t, "service_admin_password", "Hemligt-2027").unwrap();
        for (key, value) in [
            ("service_realm", "skolan"),
            ("service_realm", "x.test\nrm"),
            ("service_netbios", "två ord"),
            ("service_admin_password", "kort"),
        ] {
            assert!(set(&mut t, key, value).is_err(), "{key} {value}");
        }
        let s = &node(&t, &name).ns.services[0];
        assert_eq!(crate::ad::realm(s), "skolan.test");
        assert_eq!(crate::ad::admin_password(s), "Hemligt-2027");
    }

    fn node<'a>(t: &'a Topology, name: &str) -> &'a crate::model::Node {
        t.nodes.iter().find(|n| n.name == name).unwrap()
    }

    #[test]
    fn tester_laggs_till_andras_tas_bort_och_foljer_med_vid_namnbyte() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "pc", "name": "pc1"})).unwrap();
        apply(&mut t, json!({"op": "add_device", "kind": "pc", "name": "pc2"})).unwrap();
        let check = json!({"typ": "nar", "fran": "pc1", "till": "pc2"});
        apply(&mut t, json!({"op": "set_test", "check": check, "name": "ett"})).unwrap();
        assert_eq!((t.tests[0].id, t.tests[0].enabled), (1, true));
        apply(&mut t, json!({"op": "set_test", "id": 1, "enabled": false})).unwrap();
        assert!(!t.tests[0].enabled && t.tests[0].name == "ett");
        apply(
            &mut t,
            json!({"op": "rename_device", "name": "pc1", "new_name": "kontor"}),
        )
        .unwrap();
        assert!(t.tests[0].check.text().contains("kontor"));
        // Utan check, okänt nummer och farliga värden nekas utan att ändra något.
        let before = t.tests.clone();
        for bad in [
            json!({"op": "set_test"}),
            json!({"op": "set_test", "id": 9, "enabled": true}),
            json!({"op": "set_test", "check": {"typ": "nar", "fran": "kontor", "till": "-x"}}),
            json!({"op": "remove_test", "id": 9}),
        ] {
            assert!(apply(&mut t, bad.clone()).is_err(), "{bad}");
        }
        assert_eq!(t.tests, before);
        apply(&mut t, json!({"op": "remove_test", "id": 1})).unwrap();
        assert!(t.tests.is_empty());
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
    fn set_bond_och_bondets_granssnitt() {
        let mut t = Topology::default();
        for (k, n) in [("switch", "s1"), ("pc", "pc1")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "pc1", "b": "s1"})).unwrap();
        let bad = json!({"op": "set_bond", "a": "pc1", "b": "s1", "mode": "lacp"});
        assert!(apply(&mut t, bad.clone()).is_err());
        apply(&mut t, json!({"op": "connect", "a": "pc1", "b": "s1"})).unwrap();
        apply(&mut t, bad).unwrap();
        let bond_name = format!("bond{}", t.links[0].id);
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "pc1", "iface": bond_name, "addrs": ["10.0.0.1/24"], "up": false}),
        )
        .unwrap();
        assert_eq!(t.links[0].a.iface.addrs, ["10.0.0.1/24"]);
        assert!(t.links.iter().all(|l| !l.a.iface.up));
        // Adresser på en av de andra kablarna nekas, men den går att stänga av.
        assert!(
            apply(
                &mut t,
                json!({"op": "set_interface", "device": "pc1", "iface": "eth1", "addrs": []})
            )
            .is_err()
        );
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "pc1", "iface": "eth1", "up": true}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_bond", "a": "s1", "b": "pc1", "mode": "off"}),
        )
        .unwrap();
        assert!(t.links.iter().all(|l| l.bond.is_none()));
    }

    #[test]
    fn set_switch_och_portfalt() {
        let mut t = Topology::default();
        for (k, n) in [("ovsswitch", "sw1"), ("switch", "br1")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "sw1", "b": "br1"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_switch", "name": "sw1", "rstp": true, "priority": 4096, "forward_delay": 4}),
        )
        .unwrap();
        assert!(t.nodes[0].switch.stp && t.nodes[0].switch.rstp);
        apply(&mut t, json!({"op": "set_switch", "name": "br1", "rstp": true})).unwrap();
        assert!(
            apply(
                &mut t,
                json!({"op": "set_switch", "name": "br1", "priority": 100})
            )
            .is_err()
        );
        let port = t.links[0].b.iface.name.clone();
        apply(&mut t, json!({"op": "set_interface", "device": "br1", "iface": port, "stp_cost": 50, "stp_priority": 16})).unwrap();
        assert_eq!(
            (t.links[0].b.iface.stp_cost, t.links[0].b.iface.stp_priority),
            (Some(50), Some(16))
        );
    }

    #[test]
    fn set_interface_qos() {
        let mut t = Topology::default();
        for (k, n) in [("pc", "pc1"), ("switch", "sw1")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "pc1", "b": "sw1"})).unwrap();
        let qos = json!({"rate_kbit": 1000, "classes": [{"name": "tal", "matches": [{"proto": "udp", "port": 5004}]}]});
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "pc1", "iface": "eth0", "qos": qos}),
        )
        .unwrap();
        assert_eq!(t.links[0].a.iface.qos.as_ref().unwrap().classes[0].priority, 4);
        let port = t.links[0].b.iface.name.clone();
        assert!(
            apply(
                &mut t,
                json!({"op": "set_interface", "device": "sw1", "iface": port, "qos": qos})
            )
            .is_err()
        );
        let bad = json!({"classes": [{"name": "x", "matches": [{"source": "server"}]}]});
        assert!(
            apply(
                &mut t,
                json!({"op": "set_interface", "device": "pc1", "iface": "eth0", "qos": bad})
            )
            .is_err()
        );
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "pc1", "iface": "eth0", "qos": {}}),
        )
        .unwrap();
        assert!(t.links[0].a.iface.qos.is_none());
    }

    #[test]
    fn set_cable_satter_och_tar_bort() {
        let mut t = Topology::default();
        for (k, n) in [("pc", "pc1"), ("pc", "pc2")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "pc1", "b": "pc2"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_cable", "a": "pc2", "b": "pc1", "delay_ms": 20, "loss_percent": 1.5}),
        )
        .unwrap();
        let n = t.links[0].netem.unwrap();
        assert_eq!((n.delay_ms, n.loss_hundredths, n.rate_kbit), (20, 150, 0));
        for bad in [
            json!({"op": "set_cable", "a": "pc1", "b": "pc2", "loss_percent": 101}),
            json!({"op": "set_cable", "a": "pc1", "b": "pc2", "delay_ms": 70000}),
            json!({"op": "set_cable", "a": "pc1", "b": "pc2", "a_iface": "eth9", "delay_ms": 1}),
        ] {
            assert!(apply(&mut t, bad).is_err());
        }
        apply(
            &mut t,
            json!({"op": "set_cable", "a": "pc1", "b": "pc2", "delay_ms": 0, "loss_percent": 0}),
        )
        .unwrap();
        assert!(t.links[0].netem.is_none());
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
        // VLAN fungerar också på en port i en Linuxbrygga.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "br1"}),
        )
        .unwrap();
        apply(&mut t, json!({"op": "connect", "a": "br1", "b": "pc1"})).unwrap();
        let br = node(&t, "br1").id;
        let pc = node(&t, "pc1").id;
        let port = t
            .links
            .iter()
            .find(|l| l.a.node == br && l.b.node == pc)
            .map(|l| l.a.iface.name.clone())
            .unwrap();
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "br1", "iface": port, "vlan": {"Trunk": [10, 20]}}),
        )
        .unwrap();
        let l = t.links.iter().find(|l| l.a.node == br && l.b.node == pc).unwrap();
        assert_eq!(l.a.iface.vlan, VlanMode::Trunk(vec![10, 20]));
    }

    #[test]
    fn set_interface_port_security() {
        use crate::model::{PortSecurity, PortSecurityAction};
        let mut t = Topology::default();
        for (k, n) in [("OvsSwitch", "sw"), ("Pc", "pc1")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "sw", "b": "pc1"})).unwrap();
        let port = t.links[0].a.iface.name.clone();
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "sw", "iface": port,
                   "port_security": true, "port_security_max_macs": 3,
                   "port_security_allowed": ["02:00:00:00:00:AA"],
                   "port_security_sticky": true,
                   "port_security_action": "shutdown"}),
        )
        .unwrap();
        let ps = t.links[0].a.iface.port_security.clone().unwrap();
        assert_eq!(
            ps,
            PortSecurity {
                max_macs: 3,
                allowed: vec!["02:00:00:00:00:aa".into()],
                sticky: true,
                violation: PortSecurityAction::Shutdown,
            }
        );
        // Utan port_security slås den på av de andra fälten.
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "sw", "iface": port,
                   "port_security_allowed": []}),
        )
        .unwrap();
        assert!(
            t.links[0]
                .a
                .iface
                .port_security
                .as_ref()
                .unwrap()
                .allowed
                .is_empty()
        );
        // Felformer och fel enhet nekas innan något ändras.
        let bad = [
            json!({"op": "set_interface", "device": "pc1", "iface": "eth0",
                   "port_security": true}),
            json!({"op": "set_interface", "device": "sw", "iface": port,
                   "port_security_max_macs": 0}),
            json!({"op": "set_interface", "device": "sw", "iface": port,
                   "port_security_allowed": ["inte en adress"]}),
            json!({"op": "set_interface", "device": "sw", "iface": port,
                   "port_security": false, "port_security_max_macs": 2}),
        ];
        for b in bad {
            assert!(apply(&mut t, b.clone()).is_err(), "{b}");
        }
        // En okänd åtgärd går inte att läsa alls.
        assert!(
            serde_json::from_value::<Edit>(json!({
                "op": "set_interface", "device": "sw", "iface": port,
                "port_security_action": "stäng"
            }))
            .is_err()
        );
        assert_eq!(t.links[0].a.iface.port_security.as_ref().unwrap().max_macs, 3);
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "sw", "iface": port,
                   "port_security": false}),
        )
        .unwrap();
        assert!(t.links[0].a.iface.port_security.is_none());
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
    fn natverkssystem_far_flera_portar() {
        let mut t = Topology::default();
        for (kind, name) in [("Vm", "ros"), ("Switch", "sw1"), ("Switch", "sw2")] {
            apply(&mut t, json!({"op": "add_device", "kind": kind, "name": name})).unwrap();
        }
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ros", "vm_system": "mikrotik"}),
        )
        .unwrap();
        for sw in ["sw1", "sw2"] {
            apply(&mut t, json!({"op": "connect", "a": "ros", "b": sw})).unwrap();
        }
        let id = node(&t, "ros").id;
        assert_eq!(t.links_of(id).count(), 2);
        let port = crate::vmsys::ports(&t, id)[1].1.iface.name.clone();
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "ros", "iface": port, "addrs": ["10.2.0.1/24"]}),
        )
        .unwrap();
        assert_eq!(crate::vmsys::spec_ports(&t, id)[1], ["10.2.0.1/24"]);
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "ros", "vm_system": "cisco"})
            )
            .is_err()
        );
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ros", "vm_system": "none"}),
        )
        .unwrap();
        assert!(node(&t, "ros").vm.system.is_none());
    }

    #[test]
    fn set_device_satter_nat66_och_ipv6_portar() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Router", "name": "r"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "r", "nat_iface": "eth1", "nat66": true,
                   "forward_ports": ["8080:tcp:[fd00::10]:80"]}),
        )
        .unwrap();
        let r = node(&t, "r");
        assert!(r.ns.nat66);
        assert_eq!(r.ns.forwards[0].to, "fd00::10");
    }

    #[test]
    fn set_device_nat_brandvaggar_och_portar() {
        use crate::model::{ForwardPort, ForwardProto};
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Router", "name": "r"})).unwrap();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "r", "nat_iface": " eth1 ", "firewall": true,
                   "forward_ports": ["8080:tcp:10.0.0.10:80", " 5353:UDP:10.0.0.11:53 "]}),
        )
        .unwrap();
        let r = node(&t, "r");
        assert_eq!(r.ns.nat_iface, "eth1");
        assert!(r.ns.firewall);
        assert_eq!(
            r.ns.forwards,
            vec![
                ForwardPort {
                    proto: ForwardProto::Tcp,
                    external: 8080,
                    to: "10.0.0.10".into(),
                    internal: 80,
                },
                ForwardPort {
                    proto: ForwardProto::Udp,
                    external: 5353,
                    to: "10.0.0.11".into(),
                    internal: 53,
                },
            ]
        );
        // En tom sträng tar bort WAN, en tom lista tömmer portarna och
        // kryssrutan stänger av brandväggen.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "r", "nat_iface": "",
                   "firewall": false, "forward_ports": []}),
        )
        .unwrap();
        let r = node(&t, "r");
        assert!(r.ns.nat_iface.is_empty() && !r.ns.firewall && r.ns.forwards.is_empty());
        // Nekade former lämnas som fel, och en felformad rad ändrar inget.
        for bad in [
            json!({"op": "set_device", "name": "r", "nat_iface": "eth 1"}),
            json!({"op": "set_device", "name": "r", "forward_ports": ["8080:icmp:10.0.0.10:80"]}),
            json!({"op": "set_device", "name": "r", "forward_ports": ["8080:tcp:10.0.0.10"]}),
            json!({"op": "set_device", "name": "r", "forward_ports": ["8080:tcp:10.0.0.300:80"]}),
            json!({"op": "set_device", "name": "r", "forward_ports": ["0:tcp:10.0.0.10:80"]}),
            json!({"op": "set_device", "name": "r", "forward_ports": ["8080:tcp:10.0.0.10:80:1"]}),
            json!({"op": "set_device", "name": "r", "forward_ports": [""]}),
        ] {
            assert!(apply(&mut t, bad).is_err());
        }
        let r = node(&t, "r");
        assert!(r.ns.nat_iface.is_empty() && !r.ns.firewall && r.ns.forwards.is_empty());
        // Fälten gäller bara en nod med egen namnrymd.
        for bad in [
            json!({"op": "set_device", "name": "sw", "nat_iface": "eth1"}),
            json!({"op": "set_device", "name": "sw", "firewall": true}),
            json!({"op": "set_device", "name": "sw", "forward_ports": []}),
        ] {
            assert!(apply(&mut t, bad).is_err());
        }
        // En felformad port lämnar de andra fälten i ändringen orörda.
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "r", "nat_iface": "eth9",
                       "forward_ports": ["fel"]}),
            )
            .is_err()
        );
        assert!(node(&t, "r").ns.nat_iface.is_empty());
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "r", "nat_iface": "eth 1"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("giltigt gränssnittsnamn"), "{e}");
    }

    #[test]
    fn set_device_brandvaggszoner_och_regler() {
        use crate::model::{FirewallAction, FirewallProto, FirewallRule, FirewallZone};
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "fw"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "fw",
                   "firewall_zones": ["inside:eth0:neka", " dmz:eth1, eth2:tillåt "],
                   "firewall_rules": ["inside:outside:tcp:443:tillåt:logga", "dmz:inside::0:neka"]}),
        )
        .unwrap();
        let fw = node(&t, "fw");
        assert_eq!(
            fw.ns.firewall_zones,
            vec![
                FirewallZone {
                    name: "inside".into(),
                    ifaces: vec!["eth0".into()],
                    policy: FirewallAction::Deny,
                },
                FirewallZone {
                    name: "dmz".into(),
                    ifaces: vec!["eth1".into(), "eth2".into()],
                    policy: FirewallAction::Allow,
                },
            ]
        );
        assert_eq!(
            fw.ns.firewall_rules,
            vec![
                FirewallRule {
                    in_zone: "inside".into(),
                    out_zone: "outside".into(),
                    proto: FirewallProto::Tcp,
                    port: 443,
                    action: FirewallAction::Allow,
                    log: true,
                    ..FirewallRule::default()
                },
                FirewallRule {
                    in_zone: "dmz".into(),
                    out_zone: "inside".into(),
                    action: FirewallAction::Deny,
                    ..FirewallRule::default()
                },
            ]
        );
        // En tom lista tömmer zonerna och reglerna.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "fw", "firewall_zones": [], "firewall_rules": []}),
        )
        .unwrap();
        let fw = node(&t, "fw");
        assert!(fw.ns.firewall_zones.is_empty() && fw.ns.firewall_rules.is_empty());
        assert_eq!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "fw", "firewall_zones": ["inside:eth0:neka"]}),
            )
            .unwrap(),
            "Ändrade \"fw\": brandväggens zoner (1)."
        );
        // Nekade former lämnas som fel, och en felformad rad ändrar inget.
        for bad in [
            json!({"op": "set_device", "name": "fw", "firewall_zones": ["inside:eth0"]}),
            json!({"op": "set_device", "name": "fw", "firewall_zones": ["inside:eth 0:neka"]}),
            json!({"op": "set_device", "name": "fw", "firewall_zones": ["inside:eth0:släpp"]}),
            json!({"op": "set_device", "name": "fw", "firewall_zones": [""]}),
            json!({"op": "set_device", "name": "fw", "firewall_rules": ["inside:outside:tcp"]}),
            json!({"op": "set_device", "name": "fw", "firewall_rules": ["inside:outside:sctp:443:tillåt"]}),
            json!({"op": "set_device", "name": "fw", "firewall_rules": ["inside:outside:tcp:70000:tillåt"]}),
            json!({"op": "set_device", "name": "fw", "firewall_rules": ["inside:outside:tcp:443:släpp"]}),
            json!({"op": "set_device", "name": "fw", "firewall_rules": ["inside:outside:tcp:443:tillåt:loggar"]}),
        ] {
            assert!(apply(&mut t, bad).is_err());
        }
        assert_eq!(node(&t, "fw").ns.firewall_zones.len(), 1);
        assert!(node(&t, "fw").ns.firewall_rules.is_empty());
        // En felformad rad lämnar de andra fälten i ändringen orörda.
        assert!(
            apply(
                &mut t,
                json!({"op": "set_device", "name": "fw", "gateway": "10.0.0.1",
                       "firewall_rules": ["fel"]}),
            )
            .is_err()
        );
        assert!(node(&t, "fw").ns.gateway.is_empty());
        // Fälten gäller bara en nod med egen namnrymd.
        for bad in [
            json!({"op": "set_device", "name": "sw", "firewall_zones": []}),
            json!({"op": "set_device", "name": "sw", "firewall_rules": []}),
        ] {
            assert!(apply(&mut t, bad).is_err());
        }
    }

    #[test]
    fn set_device_services() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "web1"})).unwrap();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        // Fälten skapar tjänsten om den saknas.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "web1", "service_engine": "apache",
                   "service_port": 8080, "service_page": "<h1>Hej</h1>"}),
        )
        .unwrap();
        let s = &node(&t, "web1").ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].engine, ServiceEngine::Apache);
        assert_eq!(s[0].port, 8080);
        assert_eq!(s[0].page, "<h1>Hej</h1>");
        // Bara porten ändras; motor och HTML är kvar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "web1", "service_port": 0}),
        )
        .unwrap();
        let s = &node(&t, "web1").ns.services;
        assert_eq!(s[0].port, 0);
        assert_eq!(s[0].engine, ServiceEngine::Apache);
        assert_eq!(s[0].page, "<h1>Hej</h1>");
        // Andra fält lämnar tjänsterna i fred.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "web1", "gateway": "10.30.0.10"}),
        )
        .unwrap();
        assert_eq!(node(&t, "web1").ns.services.len(), 1);
        // En switch har ingen namnrymd att köra tjänsten i.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw", "service_port": 80}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("service_engine"), "{e}");
        assert!(node(&t, "sw").ns.services.is_empty());
    }

    #[test]
    fn set_device_tidsserver() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "tid"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "tid", "service_engine": "chrony"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "tid", "service_allowed_networks": ["10.0.0.0/24"],
                   "ntp_servers": ["10.9.0.1", " "]}),
        )
        .unwrap();
        let n = node(&t, "tid");
        assert_eq!(n.ns.services[0].kind, ServiceKind::Ntp);
        assert_eq!(n.ns.services[0].allowed_networks, ["10.0.0.0/24"]);
        assert_eq!(n.ns.ntp_servers, ["10.9.0.1"]);
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "tid", "ntp_servers": ["ntp.se"]}),
        );
        assert!(e.unwrap_err().to_string().contains("IPv4"));
    }

    #[test]
    fn set_device_loggserver() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "logg"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "logg", "service_engine": "rsyslog",
                   "syslog_server": "10.9.0.1", "syslog_tcp": true}),
        )
        .unwrap();
        let n = node(&t, "logg");
        assert_eq!(n.ns.services[0].kind, ServiceKind::Syslog);
        assert_eq!((n.ns.syslog_server.as_str(), n.ns.syslog_tcp), ("10.9.0.1", true));
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "logg", "syslog_server": "logg.se"}),
        );
        assert!(e.unwrap_err().to_string().contains("IPv4"));
    }

    #[test]
    fn set_device_overvakning() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "mon"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "mon", "service_targets": ["10.0.0.2"],
                   "service_community": "hemlig1"}),
        )
        .unwrap();
        let s = &node(&t, "mon").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Monitor, ServiceEngine::Netsnmp));
        assert_eq!((s.targets.len(), s.community.as_str()), (1, "hemlig1"));
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "mon", "service_community": "a b"}),
        );
        assert!(e.unwrap_err().to_string().contains("Communitysträngen"));
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "mon", "service_targets": ["mon.se"]}),
        );
        assert!(e.unwrap_err().to_string().contains("IPv4"));
    }

    #[test]
    fn set_device_dns() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "dns1"})).unwrap();
        // Motorn sätter tjänsteslaget, så att Bind9 ger en DNS-tjänst.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "dns1", "service_engine": "bind9",
                   "service_zones": [{"name": "exempel.se", "records": [
                       {"kind": "a", "name": "www", "value": "10.60.0.2"},
                       {"kind": "mx", "name": "@", "value": "mail", "priority": 10}]}]}),
        )
        .unwrap();
        let s = &node(&t, "dns1").ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].kind, s[0].engine), (ServiceKind::Dns, ServiceEngine::Bind9));
        assert_eq!(s[0].zones.len(), 1);
        assert_eq!(s[0].zones[0].records[0].kind, crate::model::DnsRecordKind::A);
        assert_eq!(s[0].zones[0].records[1].priority, 10);
        // Posterna i den första zonen, vidarebefordran, lyssnande adress och
        // nodens namnservrar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "dns1",
                   "service_records": [{"kind": "aaaa", "name": "www", "value": "fd00::2"}],
                   "service_forwarders": ["10.60.0.1", " 1.1.1.1 "],
                   "service_listen": "10.60.0.53",
                   "nameservers": ["10.60.0.53", " "] }),
        )
        .unwrap();
        let n = node(&t, "dns1");
        assert_eq!(n.ns.services[0].zones[0].records.len(), 1);
        assert_eq!(
            n.ns.services[0].zones[0].records[0].kind,
            crate::model::DnsRecordKind::Aaaa
        );
        assert_eq!(n.ns.services[0].forwarders, ["10.60.0.1", "1.1.1.1"]);
        assert_eq!(n.ns.services[0].listen, "10.60.0.53");
        assert_eq!(n.ns.nameservers, ["10.60.0.53"]);
        // En tom lista tar bort namnservrarna och filen.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "dns1", "nameservers": []}),
        )
        .unwrap();
        assert!(node(&t, "dns1").ns.nameservers.is_empty());
        // DNS-fälten gör en webbserver till en DNS-server när ingen motor anges.
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "dns2"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "dns2", "service_forwarders": ["10.60.0.1"]}),
        )
        .unwrap();
        let s = &node(&t, "dns2").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Dns, ServiceEngine::Bind9));
        // En uttrycklig webbservermotor och DNS-fält motsäger varandra.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "dns2",
                   "service_engine": "apache", "service_zones": []}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("service_engine"), "{e}");
        // Poster kräver en zon.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "dns2",
                   "service_zones": [], "service_records": []}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("service_zones"), "{e}");
        // En namnserver måste vara en IP-adress.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "dns2", "nameservers": ["inte-en-adress"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Namnservern"), "{e}");
        // En switch har ingen namnrymd.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw", "nameservers": ["10.0.0.53"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("namnrymd"), "{e}");
    }

    #[test]
    fn set_device_balancer() {
        use crate::model::Backend;
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "lb1"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "lb1", "service_engine": "haproxy",
                   "service_backends": [{"address": "10.40.0.11", "port": 0},
                                        {"address": " fd00::12 ", "port": 8080}],
                   "service_algorithm": "leastconn", "service_health_check": false}),
        )
        .unwrap();
        let s = &node(&t, "lb1").ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].kind, s[0].engine),
            (ServiceKind::Balancer, ServiceEngine::Haproxy)
        );
        assert_eq!(
            s[0].backends,
            vec![
                Backend {
                    address: "10.40.0.11".into(),
                    port: 0
                },
                Backend {
                    address: "fd00::12".into(),
                    port: 8080
                }
            ]
        );
        assert_eq!(s[0].algorithm, crate::model::BalanceAlgorithm::Leastconn);
        assert!(!s[0].health_check);
        // Bara hälsokontrollen ändras; backends och algoritm är kvar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "lb1", "service_health_check": true}),
        )
        .unwrap();
        let s = &node(&t, "lb1").ns.services[0];
        assert!(s.health_check);
        assert_eq!(s.backends.len(), 2);
        assert_eq!(s.algorithm, crate::model::BalanceAlgorithm::Leastconn);

        // Utan motor blir en ny tjänst en lastbalanserare med HAProxy.
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "lb2"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "lb2", "service_algorithm": "source"}),
        )
        .unwrap();
        let s = &node(&t, "lb2").ns.services[0];
        assert_eq!(
            (s.kind, s.engine),
            (ServiceKind::Balancer, ServiceEngine::Haproxy)
        );
        assert_eq!(s.algorithm, crate::model::BalanceAlgorithm::Source);

        // Nginx passar lastbalanseraren och behålls som motor.
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "lb3"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "lb3", "service_engine": "nginx",
                   "service_backends": [{"address": "10.40.0.11", "port": 80}]}),
        )
        .unwrap();
        let s = &node(&t, "lb3").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Balancer, ServiceEngine::Nginx));
        // En webbserver med Nginx blir lastbalanserare utan att byta motor.
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "web9"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "web9", "service_engine": "nginx"}),
        )
        .unwrap();
        assert_eq!(node(&t, "web9").ns.services[0].kind, ServiceKind::Web);
        apply(
            &mut t,
            json!({"op": "set_device", "name": "web9",
                   "service_health_check": false}),
        )
        .unwrap();
        let s = &node(&t, "web9").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Balancer, ServiceEngine::Nginx));

        // En motor som inte passar lastbalanseraren och felformade adresser nekas.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "lb1", "service_engine": "apache",
                   "service_backends": []}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("service_engine"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "lb1",
                   "service_backends": [{"address": "inte-en-adress", "port": 80}]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Backend-adressen"), "{e}");
        // DNS-fälten och lastbalanserarfälten hör till olika tjänsteslag.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "lb1",
                   "service_zones": [], "service_algorithm": "roundrobin"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("DNS-fälten"), "{e}");
        // En switch har ingen namnrymd att köra lastbalanseraren i.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw", "service_algorithm": "roundrobin"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("namnrymd"), "{e}");
    }

    #[test]
    fn set_device_vpn() {
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "gw1"}),
        )
        .unwrap();
        // Utan motor blir en ny tjänst en VPN-gateway med WireGuard.
        let msg = apply(
            &mut t,
            json!({"op": "set_device", "name": "gw1", "service_vpn_address": " 10.99.0.1/24 ",
                   "service_vpn_networks": ["10.20.0.5/24", "10.20.0.0/24", " 10.30.0.0/16 "]}),
        )
        .unwrap();
        assert!(msg.contains("VPN-gateway"), "{msg}");
        let s = &node(&t, "gw1").ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].kind, s[0].engine),
            (ServiceKind::Vpn, ServiceEngine::Wireguard)
        );
        assert_eq!(s[0].vpn_mode, VpnMode::SiteToSite);
        assert_eq!(s[0].vpn_address, "10.99.0.1/24");
        // Näten får värdbitarna nollade och dubbletter tas bort.
        assert_eq!(s[0].vpn_networks, ["10.20.0.0/24", "10.30.0.0/16"]);
        // Motor, läge och gateway sätts; de andra fälten är kvar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "gw1", "service_engine": "openvpn",
                   "service_vpn_mode": "remote-access", "service_vpn_gateway": "10.10.0.1"}),
        )
        .unwrap();
        let s = &node(&t, "gw1").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Vpn, ServiceEngine::Openvpn));
        assert_eq!(s.vpn_mode, VpnMode::RemoteAccess);
        assert_eq!(s.vpn_gateway, "10.10.0.1");
        assert_eq!(s.vpn_address, "10.99.0.1/24");
        // En tom adress och en tom lista tömmer fälten.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "gw1", "service_vpn_address": "",
                   "service_vpn_networks": [], "service_vpn_gateway": ""}),
        )
        .unwrap();
        let s = &node(&t, "gw1").ns.services[0];
        assert!(s.vpn_address.is_empty() && s.vpn_networks.is_empty() && s.vpn_gateway.is_empty());

        // Nekade former, och en felaktig ändring ändrar inget.
        for bad in [
            json!({"op": "set_device", "name": "gw1", "service_vpn_address": "10.99.0.1"}),
            json!({"op": "set_device", "name": "gw1", "service_vpn_address": "10.99.0.1/33"}),
            json!({"op": "set_device", "name": "gw1", "service_vpn_networks": ["fel"]}),
            json!({"op": "set_device", "name": "gw1", "service_vpn_networks": [""]}),
            json!({"op": "set_device", "name": "gw1", "service_vpn_gateway": "a b"}),
            json!({"op": "set_device", "name": "gw1", "service_engine": "nginx",
                   "service_vpn_address": "10.99.0.1/24"}),
            json!({"op": "set_device", "name": "gw1", "service_vpn_address": "10.99.0.1/24",
                   "service_algorithm": "roundrobin"}),
            json!({"op": "set_device", "name": "gw1", "service_vpn_address": "10.99.0.1/24",
                   "service_allowed_networks": ["10.0.0.0/24"]}),
        ] {
            assert!(apply(&mut t, bad).is_err());
        }
        assert!(node(&t, "gw1").ns.services[0].vpn_address.is_empty());
        // Ett okänt läge går inte att läsa som ändring.
        assert!(
            serde_json::from_value::<Edit>(
                json!({"op": "set_device", "name": "gw1", "service_vpn_mode": "bridge"})
            )
            .is_err()
        );
        // En switch har ingen namnrymd.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw", "service_vpn_address": "10.99.0.1/24"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("namnrymd"), "{e}");
    }

    #[test]
    fn set_device_database() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "db1"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "db1", "service_engine": "postgres",
                   "service_database": "skolan", "service_db_user": "lisa",
                   "service_db_password": "hemlig",
                   "service_allowed_networks": ["10.81.0.0/24", " 10.82.0.0/24 "],
                   "service_sql": "SELECT 1;"}),
        )
        .unwrap();
        let s = &node(&t, "db1").ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].kind, s[0].engine),
            (ServiceKind::Database, ServiceEngine::Postgres)
        );
        assert_eq!(s[0].database, "skolan");
        assert_eq!(s[0].db_user, "lisa");
        assert_eq!(s[0].db_password, "hemlig");
        assert_eq!(s[0].allowed_networks, ["10.81.0.0/24", "10.82.0.0/24"]);
        assert_eq!(s[0].sql, "SELECT 1;");
        // Bara SQL:en ändras; de andra fälten är kvar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "db1", "service_sql": "SELECT 2;"}),
        )
        .unwrap();
        let s = &node(&t, "db1").ns.services[0];
        assert_eq!(s.sql, "SELECT 2;");
        assert_eq!(s.database, "skolan");

        // Utan motor blir en ny tjänst en databasserver med PostgreSQL.
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "db2"})).unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "db2", "service_database": "data"}),
        )
        .unwrap();
        let s = &node(&t, "db2").ns.services[0];
        assert_eq!(
            (s.kind, s.engine),
            (ServiceKind::Database, ServiceEngine::Postgres)
        );
        assert_eq!(s.database, "data");

        // Fel motor, felformade namn och nät nekas.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "db1", "service_engine": "nginx",
                   "service_database": "skolan"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("service_engine"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "db1", "service_database": "Skolan"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Databasnamnet"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "db1", "service_db_user": "1lisa"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Databasanvändaren"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "db1", "service_db_password": "a\nb"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("styrtecken"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "db1",
                   "service_allowed_networks": ["10.0.0.1/33"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("giltigt nät"), "{e}");
        // Databasfälten hör inte ihop med DNS- eller lastbalanserarfälten.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "db1",
                   "service_database": "x", "service_algorithm": "roundrobin"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Databasfälten"), "{e}");
        // En switch har ingen namnrymd att köra databasen i.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw", "service_database": "x"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("namnrymd"), "{e}");
    }

    #[test]
    fn set_device_ids() {
        use crate::model::{IdsAction, IdsMode, IdsProto};
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "ids1"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1", "service_engine": "snort",
                   "service_ids_mode": "ips", "service_ids_iface": " eth1 ",
                   "service_ids_rules": [
                       {"name": "ping", "action": "drop", "proto": "icmp"},
                       {"name": "web", "enabled": false, "proto": "tcp", "port": 80,
                        "pattern": "GET /admin"}]}),
        )
        .unwrap();
        let s = &node(&t, "ids1").ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].kind, s[0].engine), (ServiceKind::Ids, ServiceEngine::Snort));
        assert_eq!(s[0].ids_mode, IdsMode::Ips);
        assert_eq!(s[0].ids_iface, "eth1");
        assert_eq!(s[0].ids_rules.len(), 2);
        assert_eq!(
            (s[0].ids_rules[0].action, s[0].ids_rules[0].proto),
            (IdsAction::Drop, IdsProto::Icmp)
        );
        assert!(!s[0].ids_rules[1].enabled);

        // Bara läget ändras; motorn, gränssnittet och reglerna är kvar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1", "service_ids_mode": "ids"}),
        )
        .unwrap();
        let s = &node(&t, "ids1").ns.services[0];
        assert_eq!(
            (s.kind, s.engine, s.ids_mode),
            (ServiceKind::Ids, ServiceEngine::Snort, IdsMode::Ids)
        );
        assert_eq!((s.ids_iface.as_str(), s.ids_rules.len()), ("eth1", 2));

        // Tomma regler på en befintlig IDS ger inga regler.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1", "service_ids_rules": []}),
        )
        .unwrap();
        assert!(node(&t, "ids1").ns.services[0].ids_rules.is_empty());

        // Utan motor blir en ny tjänst en IDS med Suricata och standardreglerna.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "ids2"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ids2", "service_ids_mode": "ips"}),
        )
        .unwrap();
        let s = &node(&t, "ids2").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Ids, ServiceEngine::Suricata));
        assert_eq!(s.ids_rules, crate::ids::default_rules());
        // Bara en motor räcker också, och även då får den standardreglerna.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "ids3"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ids3", "service_engine": "snort"}),
        )
        .unwrap();
        let s = &node(&t, "ids3").ns.services[0];
        assert_eq!(
            (s.kind, s.engine, s.ids_rules.len()),
            (ServiceKind::Ids, ServiceEngine::Snort, 3)
        );

        // Fel: motor av fel slag, felformade regler, fel gränssnitt och en switch.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1", "service_engine": "nginx",
                   "service_ids_mode": "ids"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("IDS/IPS-tjänst"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1",
                   "service_ids_rules": [{"name": "a\"; sid:1"}]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Regelnamnet"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1",
                   "service_ids_rules": [{"name": "ok", "pattern": "a|00|b"}]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Regeltexten"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1", "service_ids_iface": "-i x"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("gränssnitt"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "ids1", "service_ids_mode": "ids",
                   "service_blocked_domains": ["exempel.se"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("samma ändring"), "{e}");
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw1"}),
        )
        .unwrap();
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw1", "service_ids_mode": "ids"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("egen namnrymd"), "{e}");
    }

    #[test]
    fn set_device_proxy() {
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Pc", "name": "proxy1"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "proxy1", "service_engine": "tinyproxy",
                   "service_port": 8080,
                   "service_allowed_networks": ["10.70.0.0/24", " fd00::/64 "],
                   "service_blocked_domains": ["Exempel.SE.", "exempel.se", "ond.example"]}),
        )
        .unwrap();
        let s = &node(&t, "proxy1").ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].kind, s[0].engine),
            (ServiceKind::Proxy, ServiceEngine::Tinyproxy)
        );
        assert_eq!(s[0].port, 8080);
        assert_eq!(s[0].allowed_networks, ["10.70.0.0/24", "fd00::/64"]);
        // Gemener, utan avslutande punkt och utan dubbletter.
        assert_eq!(s[0].blocked_domains, ["exempel.se", "ond.example"]);

        // Bara domänerna ändras; motorn, porten och näten är kvar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "proxy1",
                   "service_blocked_domains": ["ny.example"]}),
        )
        .unwrap();
        let s = &node(&t, "proxy1").ns.services[0];
        assert_eq!(s.blocked_domains, ["ny.example"]);
        assert_eq!((s.kind, s.engine), (ServiceKind::Proxy, ServiceEngine::Tinyproxy));
        assert_eq!(s.port, 8080);

        // Nät på en befintlig proxyserver ändrar inte tjänsteslaget.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "proxy1",
                   "service_allowed_networks": ["10.71.0.0/24"]}),
        )
        .unwrap();
        let s = &node(&t, "proxy1").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Proxy, ServiceEngine::Tinyproxy));
        assert_eq!(s.allowed_networks, ["10.71.0.0/24"]);

        // Utan motor blir en ny tjänst en proxyserver med Squid.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Pc", "name": "proxy2"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "proxy2",
                   "service_blocked_domains": ["exempel.se"]}),
        )
        .unwrap();
        let s = &node(&t, "proxy2").ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Proxy, ServiceEngine::Squid));

        // Fel motor, felformade domäner och blandade tjänsteslag nekas.
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "proxy1", "service_engine": "nginx",
                   "service_blocked_domains": ["exempel.se"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("service_engine"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "proxy1",
                   "service_blocked_domains": ["inte en domän"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("giltigt domännamn"), "{e}");
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "proxy1",
                   "service_blocked_domains": ["exempel.se"], "service_database": "x"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Proxyns fält"), "{e}");
        // En switch har ingen namnrymd att köra proxyn i.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw",
                   "service_blocked_domains": ["exempel.se"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("namnrymd"), "{e}");
    }

    #[test]
    fn set_device_mail() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "post1"})).unwrap();
        let msg = apply(
            &mut t,
            json!({"op": "set_device", "name": "post1", "service_mail_domain": "Norr.Lab",
                   "service_accounts": [{"name": "anna", "password": "hemlig"}]}),
        )
        .unwrap();
        assert!(!msg.contains("hemlig"), "{msg}");
        let s = &t.nodes[0].ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Mail, ServiceEngine::Postfix));
        assert_eq!(s.mail_domain, "norr.lab");
        assert_eq!(s.accounts[0].name, "anna");
        for (fields, expected) in [
            (json!({"service_mail_domain": "lab"}), "e-postdomän"),
            (json!({"service_accounts": [{"name": "A b"}]}), "kontonamn"),
            (
                json!({"service_accounts": [{"name": "a"}, {"name": "a"}]}),
                "två gånger",
            ),
            (
                json!({"service_mail_domain": "a.lab", "service_engine": "nginx"}),
                "e-postserver",
            ),
            (
                json!({"service_mail_domain": "a.lab", "service_database": "x"}),
                "E-postfälten",
            ),
        ] {
            let mut change = json!({"op": "set_device", "name": "post1"});
            change
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let e = apply(&mut t, change).unwrap_err().to_string();
            assert!(e.contains(expected), "{e}");
        }
    }

    #[test]
    fn set_device_fileserver() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "fil1"})).unwrap();
        let msg = apply(
            &mut t,
            json!({"op": "set_device", "name": "fil1",
                   "service_shares": [{"name": "delad", "users": ["anna"]}]}),
        )
        .unwrap();
        assert!(msg.contains("filserver"), "{msg}");
        apply(
            &mut t,
            json!({"op": "set_device", "name": "fil1",
                   "service_accounts": [{"name": "anna", "password": "hemlig"}],
                   "service_allowed_networks": ["10.0.0.0/24"]}),
        )
        .unwrap();
        let s = &t.nodes[0].ns.services[0];
        assert_eq!(
            (s.kind, s.engine),
            (ServiceKind::Fileserver, ServiceEngine::Samba)
        );
        assert_eq!(s.accounts[0].name, "anna");
        assert_eq!(s.allowed_networks, ["10.0.0.0/24"]);
        for (fields, expected) in [
            (json!({"service_shares": [{"name": "A b"}]}), "utdelningsnamn"),
            (
                json!({"service_shares": [], "service_base_dn": "dc=a"}),
                "kan inte sättas",
            ),
        ] {
            let mut change = json!({"op": "set_device", "name": "fil1"});
            change
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let e = apply(&mut t, change).unwrap_err().to_string();
            assert!(e.contains(expected), "{e}");
        }
    }

    #[test]
    fn dot1x_is_set_on_switch_server_and_port() {
        let mut t = Topology::default();
        for (kind, name) in [("Switch", "br0"), ("Pc", "pc1"), ("Pc", "rad")] {
            apply(&mut t, json!({"op": "add_device", "kind": kind, "name": name})).unwrap();
        }
        apply(&mut t, json!({"op": "connect", "a": "br0", "b": "pc1"})).unwrap();
        let msg = apply(
            &mut t,
            json!({"op": "set_device", "name": "rad", "service_radius_secret": "hemlis",
                   "service_accounts": [{"name": "anna", "password": "pumpaburk"}]}),
        )
        .unwrap();
        assert!(!msg.contains("pumpaburk"), "{msg}");
        apply(
            &mut t,
            json!({"op": "set_device", "name": "br0", "dot1x_address": "10.0.0.250/24",
                   "dot1x_server": "10.0.0.1", "dot1x_secret": "hemlis"}),
        )
        .unwrap();
        let port = |t: &Topology, i: usize| {
            let l = &t.links[0];
            [&l.a, &l.b][i].iface.clone()
        };
        let sw_if = port(&t, 0).name;
        let pc_if = port(&t, 1).name;
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "br0", "iface": sw_if, "dot1x": true}),
        )
        .unwrap();
        let msg = apply(
            &mut t,
            json!({"op": "set_interface", "device": "pc1", "iface": pc_if,
                   "dot1x_identity": "anna", "dot1x_password": "pumpaburk"}),
        )
        .unwrap();
        assert!(!msg.contains("pumpaburk"), "{msg}");
        assert!(port(&t, 0).dot1x);
        assert_eq!(port(&t, 1).eap.unwrap().identity, "anna");
        let s = &t.nodes[2].ns.services[0];
        assert_eq!(
            (s.kind, s.engine),
            (ServiceKind::Radius, ServiceEngine::Freeradius)
        );
        assert_eq!(s.radius_secret, "hemlis");
        assert_eq!(t.nodes[0].switch.dot1x.as_ref().unwrap().server, "10.0.0.1");

        for (change, expected) in [
            (
                json!({"op": "set_device", "name": "pc1", "dot1x_server": "10.0.0.1"}),
                "typ Switch",
            ),
            (
                json!({"op": "set_device", "name": "br0", "dot1x_address": "10.0.0.250"}),
                "managementadress",
            ),
            (
                json!({"op": "set_device", "name": "br0", "dot1x_secret": "a b"}),
                "hemligheten",
            ),
            (
                json!({"op": "set_interface", "device": "pc1", "iface": pc_if, "dot1x": true}),
                "typ Switch",
            ),
            (
                json!({"op": "set_interface", "device": "br0", "iface": sw_if,
                       "dot1x_identity": "anna"}),
                "datorns ände",
            ),
        ] {
            let e = apply(&mut t, change).unwrap_err().to_string();
            assert!(e.contains(expected), "{e}");
        }
        // Samma inställningar gäller en Open vSwitch.
        t.nodes[0].kind = NodeKind::OvsSwitch;
        apply(
            &mut t,
            json!({"op": "set_interface", "device": "br0", "iface": sw_if, "dot1x": true}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "br0", "dot1x_address": ""}),
        )
        .unwrap();
        assert!(t.nodes[0].switch.dot1x.is_none());
    }

    #[test]
    fn set_device_pppoe() {
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "r1"}),
        )
        .unwrap();
        let msg = apply(
            &mut t,
            json!({"op": "set_device", "name": "r1",
                   "pppoe": {"iface": "eth0", "username": "anna", "password": "Hemlig-77"},
                   "pppoe_server": {"iface": "eth1", "accounts": [{"name": "bo"}]}}),
        )
        .unwrap();
        assert!(!msg.contains("Hemlig"), "{msg}");
        assert_eq!(t.nodes[0].ns.pppoe.as_ref().unwrap().username, "anna");
        assert_eq!(t.nodes[0].ns.pppoe_server.as_ref().unwrap().local, "10.64.0.1");
        let bad = json!({"op": "set_device", "name": "r1",
                         "pppoe": {"iface": "eth0", "username": "anna", "password": "a\"b"}});
        assert!(apply(&mut t, bad).is_err());
        apply(
            &mut t,
            json!({"op": "set_device", "name": "r1", "pppoe": {"iface": ""}, "pppoe_server": {"iface": ""}}),
        )
        .unwrap();
        assert!(t.nodes[0].ns.pppoe.is_none() && t.nodes[0].ns.pppoe_server.is_none());
    }

    #[test]
    fn set_device_ldap() {
        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "kat1"})).unwrap();
        let msg = apply(
            &mut t,
            json!({"op": "set_device", "name": "kat1", "service_base_dn": "dc=skolan,dc=lab",
                   "service_accounts": [{"name": "anna", "full_name": "Anna", "password": "hemlig"}],
                   "service_groups": [{"name": "larare", "members": ["anna"]}]}),
        )
        .unwrap();
        assert!(!msg.contains("hemlig"), "{msg}");
        let s = &t.nodes[0].ns.services[0];
        assert_eq!((s.kind, s.engine), (ServiceKind::Ldap, ServiceEngine::Slapd));
        assert_eq!(s.groups[0].members, ["anna"]);
        // Kontona hör till katalogen när tjänsten redan är en sådan.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "kat1", "service_accounts": [{"name": "bo"}]}),
        )
        .unwrap();
        let s = &t.nodes[0].ns.services[0];
        assert_eq!((s.kind, s.accounts[0].name.as_str()), (ServiceKind::Ldap, "bo"));
        for (fields, expected) in [
            (json!({"service_base_dn": "o=x"}), "bas-DN"),
            (json!({"service_groups": [{"name": "A"}]}), "gruppnamn"),
            (
                json!({"service_base_dn": "dc=a", "service_mail_domain": "a.lab"}),
                "Katalogfälten",
            ),
        ] {
            let mut change = json!({"op": "set_device", "name": "kat1"});
            change
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let e = apply(&mut t, change).unwrap_err().to_string();
            assert!(e.contains(expected), "{e}");
        }
    }

    #[test]
    fn set_device_vrrp() {
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "r1"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "r1",
                   "vrrp": [{"iface": "eth0", "vrid": 10, "priority": 150,
                             "address": "10.0.0.254/24", "track": "eth1"}]}),
        )
        .unwrap();
        let r = &t.nodes[0];
        assert!(r.ns.forwarding);
        let v = &r.ns.vrrp[0];
        assert_eq!((v.vrid, v.priority, v.advert, v.nopreempt), (10, 150, 0, false));
        for bad in [
            json!([{"address": "10.0.0.254"}]),
            json!([{"address": "10.0.0.254/24", "vrid": 0}]),
            json!([{"address": "10.0.0.254/24", "priority": 255}]),
            json!([{"address": "10.0.0.254/24", "iface": "eth0\nx"}]),
        ] {
            let op = json!({"op": "set_device", "name": "r1", "vrrp": bad});
            assert!(apply(&mut t, op.clone()).is_err(), "{op}");
        }
        apply(&mut t, json!({"op": "set_device", "name": "r1", "vrrp": []})).unwrap();
        assert!(t.nodes[0].ns.vrrp.is_empty());
    }

    #[test]
    fn set_device_ospf() {
        let mut t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "01a")
            .unwrap()
            .build)();
        apply(&mut t, json!({"op": "set_device", "name": "a", "ospf": true})).unwrap();
        let a = t.nodes.iter().find(|n| n.name == "a").unwrap();
        let o = a.ns.routing.ospf.clone().unwrap();
        assert!(a.ns.forwarding && o.ifaces.len() == 1 && o.ifaces[0].iface == "eth0");
        apply(
            &mut t,
            json!({"op": "set_device", "name": "a", "ospf_router_id": "9.9.9.9", "ospf_hello": 2,
                   "ospf_default_originate": true,
                   "ospf_ifaces": [{"iface": "eth0", "area": "1", "cost": 7, "passive": true}]}),
        )
        .unwrap();
        let a = t.nodes.iter().find(|n| n.name == "a").unwrap();
        let o = a.ns.routing.ospf.as_ref().unwrap();
        assert_eq!(
            (o.router_id.as_str(), o.hello, o.default_originate),
            ("9.9.9.9", 2, true)
        );
        assert_eq!((o.ifaces[0].cost, o.ifaces[0].passive), (7, true));
        for bad in [
            json!({"ospf_router_id": "fel"}),
            json!({"ospf_ifaces": [{"iface": "eth0\nx"}]}),
            json!({"ospf_ifaces": [{"iface": "eth0", "area": "noll"}]}),
            json!({"ospf": false, "ospf_hello": 1}),
        ] {
            let mut v = json!({"op": "set_device", "name": "a"});
            v.as_object_mut()
                .unwrap()
                .extend(bad.as_object().unwrap().clone());
            assert!(apply(&mut t, v.clone()).is_err(), "{v}");
        }
        let br = json!({"op": "set_device", "name": "br0", "ospf": true});
        assert!(apply(&mut t, br).is_err());
        apply(&mut t, json!({"op": "set_device", "name": "a", "ospf": false})).unwrap();
        assert!(t.nodes.iter().all(|n| n.ns.routing.is_empty()));
    }

    #[test]
    fn set_device_bgp_och_rip() {
        let mut t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "01a")
            .unwrap()
            .build)();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "a", "bgp_asn": 65010, "bgp_networks": ["10.1.0.0/24"],
                   "bgp_neighbors": [{"address": " 10.0.0.2 ", "remote_as": 65020}],
                   "bgp_redistribute_connected": true, "rip": true}),
        )
        .unwrap();
        let a = t.nodes.iter().find(|n| n.name == "a").unwrap();
        let b = a.ns.routing.bgp.as_ref().unwrap();
        assert!(a.ns.forwarding && b.asn == 65010 && b.redistribute_connected);
        assert_eq!(b.neighbors[0].address, "10.0.0.2");
        assert_eq!(a.ns.routing.rip.as_ref().unwrap().ifaces[0].iface, "eth0");
        for bad in [
            json!({"bgp_asn": 0}),
            json!({"bgp_router_id": "x"}),
            json!({"bgp_neighbors": [{"address": "x", "remote_as": 1}]}),
            json!({"bgp_neighbors": [{"address": "10.0.0.2", "remote_as": 0}]}),
            json!({"bgp_neighbors": [{"address": "10.0.0.2", "remote_as": 1, "password": "a b"}]}),
            json!({"bgp_neighbors": [{"address": "10.0.0.2", "remote_as": 1,
                "rules_in": [{"community": "fel"}]}]}),
            json!({"bgp_networks": ["10.0.0.0/33"]}),
            json!({"rip_ifaces": [{"iface": "eth0\nx"}]}),
            json!({"bgp": false, "bgp_asn": 2}),
            json!({"rip": false, "rip_update": 5}),
        ] {
            let mut v = json!({"op": "set_device", "name": "a"});
            v.as_object_mut()
                .unwrap()
                .extend(bad.as_object().unwrap().clone());
            assert!(apply(&mut t, v.clone()).is_err(), "{v}");
        }
        assert!(apply(&mut t, json!({"op": "set_device", "name": "br0", "rip": true})).is_err());
        apply(
            &mut t,
            json!({"op": "set_device", "name": "a", "bgp": false, "rip": false}),
        )
        .unwrap();
        assert!(t.nodes.iter().all(|n| n.ns.routing.is_empty()));
    }

    #[test]
    fn set_device_ipsec_certifikat() {
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "gw1"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "gw1", "ipsec_auth": "certificate",
                   "ipsec_cert": "wrong-ca"}),
        )
        .unwrap();
        let s = &node(&t, "gw1").ns.services[0];
        assert!(crate::ipsec::is_ipsec(s));
        assert_eq!(s.ipsec_auth, IpsecAuth::Certificate);
        assert_eq!(s.ipsec_cert, IpsecCert::WrongCa);
        // Valen sparas, och standardvärdena syns inte i labbfilen.
        let json = serde_json::to_string(&t).unwrap();
        assert!(json.contains("\"ipsec_auth\":\"certificate\""), "{json}");
        apply(
            &mut t,
            json!({"op": "set_device", "name": "gw1", "ipsec_auth": "psk", "ipsec_cert": "normal"}),
        )
        .unwrap();
        let json = serde_json::to_string(&t).unwrap();
        assert!(
            !json.contains("ipsec_auth") && !json.contains("ipsec_cert"),
            "{json}"
        );
    }

    #[test]
    fn set_device_ipsec() {
        let mut t = Topology::default();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "gw1"}),
        )
        .unwrap();
        // Fälten skapar en IPsec-gateway som routar.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "gw1",
                   "service_vpn_networks": ["10.20.0.0/24", " 10.21.0.0/24 "],
                   "ipsec_psk": "hemligt-losen",
                   "ipsec_proposal": "aes256-sha256-modp2048"}),
        )
        .unwrap();
        let n = node(&t, "gw1");
        assert!(n.ns.forwarding);
        let s = &n.ns.services;
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].kind, s[0].engine),
            (ServiceKind::Vpn, ServiceEngine::Strongswan)
        );
        assert_eq!(s[0].vpn_networks, ["10.20.0.0/24", "10.21.0.0/24"]);
        assert_eq!(s[0].ipsec_psk, "hemligt-losen");
        assert_eq!(s[0].ipsec_proposal, "aes256-sha256-modp2048");
        // Tomma värden tar tillbaka standardvärdena, och motorn kan väljas
        // utan fält.
        apply(
            &mut t,
            json!({"op": "set_device", "name": "gw1", "ipsec_psk": "", "ipsec_proposal": "",
                   "service_vpn_networks": []}),
        )
        .unwrap();
        let s = &node(&t, "gw1").ns.services[0];
        assert!(s.ipsec_psk.is_empty() && s.ipsec_proposal.is_empty() && s.vpn_networks.is_empty());
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "gw2"}),
        )
        .unwrap();
        apply(
            &mut t,
            json!({"op": "set_device", "name": "gw2", "service_engine": "strongswan"}),
        )
        .unwrap();
        assert_eq!(node(&t, "gw2").ns.services[0].engine, ServiceEngine::Strongswan);
        assert_eq!(node(&t, "gw2").ns.services[0].kind, ServiceKind::Vpn);
        // Felformade värden, fel motor och blandade tjänsteslag nekas.
        for (extra, want) in [
            (json!({"ipsec_psk": "kort"}), "förhandsdelade nyckeln"),
            (
                json!({"ipsec_psk": "med mellanslag nu"}),
                "förhandsdelade nyckeln",
            ),
            (json!({"ipsec_proposal": "Fel Förslag"}), "inte välformat"),
            (
                json!({"service_vpn_networks": ["10.0.0.0/33"], "service_engine": "strongswan"}),
                "nät",
            ),
            (
                json!({"ipsec_psk": "hemligt-losen", "service_engine": "nginx"}),
                "IPsec-gateway",
            ),
            (
                json!({"ipsec_psk": "hemligt-losen", "service_database": "x"}),
                "IPsec-fälten",
            ),
        ] {
            let mut v = json!({"op": "set_device", "name": "gw1"});
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            let e = apply(&mut t, v).unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
        }
        // En switch har ingen namnrymd att köra IPsec i.
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Switch", "name": "sw"}),
        )
        .unwrap();
        let e = apply(
            &mut t,
            json!({"op": "set_device", "name": "sw", "ipsec_psk": "hemligt-losen"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("namnrymd"), "{e}");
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
        assert_eq!(NodeKind::ALL.len(), 10);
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
            "dig @10.0.0.53 www.labb.lan",
            "dig www.labb.lan AAAA +short",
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
            "dig",
            "dig @ x",
            "dig -f /etc/shadow",
            "dig a b c",
            "curl",
            "curl file:///etc/shadow",
            "curl http://",
            "curl http://-x/",
            "curl http://u:p@10.0.0.2/",
            "curl http://10.0.0.2/ http://10.0.0.3/",
            "curl -o /etc/x http://10.0.0.2/",
            "curl -d @/etc/shadow http://10.0.0.2/",
            "curl -T /etc/shadow http://10.0.0.2/",
            "curl -L http://10.0.0.2/",
            "curl -K /etc/x http://10.0.0.2/",
            "curl -m 100 http://10.0.0.2/",
            "curl 'http://10.0.0.2/;id'",
            "ping -c 3 'a b'",
            "ping -c 3 \"unterminated",
        ];
        for c in bad {
            let e = diag_allowed(c).expect_err(c);
            assert!(!e.is_empty(), "{c}");
        }
    }

    #[test]
    fn curl_byggs_om_och_gar_genom_hjalpen() {
        for (given, end) in [
            ("curl http://10.0.0.2", "--max-time 10 -g http://10.0.0.2"),
            (
                "curl -s -i -m 5 https://10.0.0.2:8443/a/b?c=1",
                "-i --max-time 5 -g https://10.0.0.2:8443/a/b?c=1",
            ),
            (
                "curl -I http://[fd00::2]/",
                "-I --max-time 10 -g http://[fd00::2]/",
            ),
        ] {
            let argv = diag_allowed(given).unwrap_or_else(|e| panic!("{given}: {e}"));
            let line = argv.join(" ");
            assert!(
                line.starts_with("curl -q -sS --noproxy * --proto =http,https ") && line.ends_with(end),
                "{line}"
            );
            let full: Vec<String> = ["ip", "netns", "exec", "pc1"]
                .into_iter()
                .map(String::from)
                .chain(argv)
                .collect();
            crate::allow::check(&full).unwrap_or_else(|e| panic!("{line}: {e}"));
        }
    }

    #[test]
    fn container_edits() {
        use crate::model::Engine;
        let mut t = Topology::default();
        for (k, n) in [("container", "ct1"), ("Pc", "pc1")] {
            apply(&mut t, json!({"op": "add_device", "kind": k, "name": n})).unwrap();
        }
        assert_eq!(node(&t, "ct1").kind, NodeKind::Container);
        assert_eq!(node(&t, "ct1").container.image, "alpine:latest");
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ct1", "engine": "podman", "image": " nginx:alpine ",
                "command": ["nginx", "-g", "daemon off;"], "container_name": "web1", "gateway": "10.0.0.254"}),
        )
        .unwrap();
        let c = node(&t, "ct1").container.clone();
        assert_eq!(c.engine, Engine::Podman);
        assert_eq!(c.image, "nginx:alpine");
        assert_eq!(c.command, ["nginx", "-g", "daemon off;"]);
        assert_eq!(c.name, "web1");
        assert_eq!(node(&t, "ct1").container_name(), "web1");
        assert_eq!(node(&t, "ct1").ns.gateway, "10.0.0.254");
        apply(
            &mut t,
            json!({"op": "set_device", "name": "ct1", "existing": true}),
        )
        .unwrap();
        assert!(node(&t, "ct1").container.existing);
        for bad in [
            json!({"image": "alpine"}),
            json!({"existing": true}),
            json!({"engine": "docker"}),
        ] {
            let mut e = bad.as_object().unwrap().clone();
            e.insert("op".into(), json!("set_device"));
            e.insert("name".into(), json!("pc1"));
            let err = apply(&mut t, serde_json::Value::Object(e))
                .unwrap_err()
                .to_string();
            assert!(err.contains("gäller bara en container"), "{err}");
        }
        for bad in [
            json!({"container_name": "-x"}),
            json!({"container_name": "a b"}),
            json!({"image": "a b"}),
            json!({"image": "-x"}),
        ] {
            let mut e = bad.as_object().unwrap().clone();
            e.insert("op".into(), json!("set_device"));
            e.insert("name".into(), json!("ct1"));
            assert!(apply(&mut t, serde_json::Value::Object(e)).is_err(), "{bad}");
        }
        assert_eq!(
            serde_json::from_value::<Request>(json!({"req": "list_containers", "engine": "docker"})).unwrap(),
            Request::ListContainers {
                engine: Some(Engine::Docker)
            }
        );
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

    #[test]
    fn inspect_requests_wire_format() {
        for (req, want) in [
            (
                Request::Routes { device: "r".into() },
                json!({"req": "routes", "device": "r"}),
            ),
            (
                Request::MacTable { device: "sw".into() },
                json!({"req": "mac_table", "device": "sw"}),
            ),
            (
                Request::Neighbors { device: "a".into() },
                json!({"req": "neighbors", "device": "a"}),
            ),
            (
                Request::Trace {
                    from: "a".into(),
                    to: "10.0.0.2".into(),
                },
                json!({"req": "trace", "from": "a", "to": "10.0.0.2"}),
            ),
            (
                Request::Troubleshoot { device: None },
                json!({"req": "troubleshoot", "device": null}),
            ),
            (
                Request::ProposeEdits {
                    edits: vec![Edit::Clear],
                    reason: "därför".into(),
                },
                json!({"req": "propose_edits", "edits": [{"op": "clear"}], "reason": "därför"}),
            ),
        ] {
            assert_eq!(serde_json::to_value(&req).unwrap(), want);
            assert_eq!(serde_json::from_value::<Request>(want).unwrap(), req);
        }
        assert_eq!(
            serde_json::from_value::<Request>(json!({"req": "troubleshoot"})).unwrap(),
            Request::Troubleshoot { device: None }
        );
    }

    #[test]
    fn answers_as_json() {
        use crate::inspect::{FdbEntry, FdbKind, NeighEntry, RouteEntry, RouteKind};
        use crate::pathtrace::{Certainty, Finding, Hop, Outcome, Problem, Trace};
        let r = routes_json(&[RouteEntry {
            dst: "default".into(),
            via: "10.0.0.1".into(),
            dev: "eth0".into(),
            proto: "static".into(),
            kind: RouteKind::Static,
            src: String::new(),
            metric: Some(10),
            table: "main".into(),
        }]);
        assert_eq!(
            (
                r[0]["dst"].as_str(),
                r[0]["source"].as_str(),
                r[0]["metric"].as_u64()
            ),
            (Some("default"), Some("statisk"), Some(10))
        );
        let f = fdb_json(&[FdbEntry {
            mac: "aa".into(),
            vlan: Some(10),
            port: "v-a".into(),
            kind: FdbKind::Dynamic,
            age_secs: Some(3),
        }]);
        assert_eq!(
            (
                f[0]["type"].as_str(),
                f[0]["vlan"].as_u64(),
                f[0]["port"].as_str()
            ),
            (Some("dynamic"), Some(10), Some("v-a"))
        );
        assert_eq!(
            neigh_json(&[NeighEntry {
                ip: "1.2.3.4".into(),
                mac: "aa".into(),
                dev: "eth0".into(),
                state: "STALE".into()
            }])[0]["state"],
            "STALE"
        );

        let mut t = Topology::default();
        apply(&mut t, json!({"op": "add_device", "kind": "Pc", "name": "pc1"})).unwrap();
        apply(
            &mut t,
            json!({"op": "add_device", "kind": "Router", "name": "r1"}),
        )
        .unwrap();
        apply(&mut t, json!({"op": "connect", "a": "pc1", "b": "r1"})).unwrap();
        let (a, b) = (t.nodes[0].id, t.nodes[1].id);
        let finding = Finding {
            certainty: Certainty::Hypothesis,
            problem: Problem::Firewall,
            node: Some(b),
            link: Some(t.links[0].id),
            message: "Brandväggen kan stoppa".into(),
            evidence: vec!["nft: drop".into()],
            fix_text: "Släpp igenom".into(),
            fix: vec![Edit::Clear],
        };
        let fj = finding_json(&t, &finding);
        assert_eq!(fj["certainty"], "hypothesis");
        assert_eq!(
            (fj["device"].as_str(), fj["link"].as_str(), fj["problem"].as_str()),
            (Some("r1"), Some("pc1 - r1"), Some("Firewall"))
        );
        assert_eq!(fj["fix"][0]["op"], "clear");
        let tr = Trace {
            from: a,
            to_ip: "10.0.0.2".into(),
            to_node: None,
            hops: vec![Hop {
                node: a,
                in_iface: String::new(),
                out_iface: "eth0".into(),
                links: vec![],
                note: "start".into(),
                nat: None,
                firewall: None,
                tunnel: None,
            }],
            outcome: Outcome::Stopped { at: b },
            findings: vec![finding],
            live: true,
        };
        let tj = trace_json(&t, &tr);
        assert_eq!(
            (
                tj["reached"].as_bool(),
                tj["stopped_at"].as_str(),
                tj["live"].as_bool()
            ),
            (Some(false), Some("r1"), Some(true))
        );
        assert_eq!(tj["hops"][0]["device"], "pc1");
        assert_eq!(tj["findings"][0]["certainty"], "hypothesis");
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
        // En process som en annan testtråd just startar kan ha kvar socketen tills dess exec.
        for _ in 0..200 {
            if UnixStream::connect(&path).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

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

#[cfg(test)]
mod server_limit_tests {
    use super::*;

    fn temp_sock(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("natlabb-lim-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("sub").join("c.sock")
    }

    fn cleanup(path: &std::path::Path) {
        unsafe { std::env::remove_var(SOCKET_ENV) };
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// Svarar på allt med "ok" tills `stop` sätts.
    fn answer(server: ControlServer) -> (Arc<AtomicBool>, std::thread::JoinHandle<ControlServer>) {
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let h = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                for p in server.poll() {
                    p.reply(Response {
                        ok: true,
                        message: "ok".into(),
                        ..Default::default()
                    });
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            server
        });
        (stop, h)
    }

    fn read_reply(s: &UnixStream) -> Option<Response> {
        let mut line = String::new();
        match BufReader::new(s.try_clone().unwrap()).read_line(&mut line) {
            Ok(n) if n > 0 => serde_json::from_str(&line).ok(),
            _ => None,
        }
    }

    #[test]
    fn default_limits() {
        let l = Limits::default();
        assert_eq!(l.max_request_bytes, 1024 * 1024);
        assert_eq!(l.max_clients, 4);
        assert!(l.read_timeout >= Duration::from_secs(10));
    }

    #[test]
    fn socket_and_dir_permissions() {
        let _g = test_env_lock();
        // Egen katalog (ingen SOCKET_ENV): 0700 på katalogen, 0600 på socketen.
        let base = std::env::temp_dir().join(format!("natlabb-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        unsafe {
            std::env::remove_var(SOCKET_ENV);
            std::env::set_var("XDG_RUNTIME_DIR", &base);
        }
        let server = ControlServer::start().unwrap();
        let sock = base.join("natlabb").join("control.sock");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&sock), 0o600);
        assert_eq!(mode(sock.parent().unwrap()), 0o700);
        drop(server);
        unsafe { std::env::remove_var("XDG_RUNTIME_DIR") };
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn oversized_request_is_refused_and_connection_closed() {
        let _g = test_env_lock();
        let path = temp_sock("big");
        unsafe { std::env::set_var(SOCKET_ENV, &path) };
        let server = ControlServer::start_with(Limits {
            max_request_bytes: 2048,
            ..Limits::default()
        })
        .unwrap();
        let (stop, h) = answer(server);

        // En rad precis under gränsen går bra.
        let mut s = UnixStream::connect(&path).unwrap();
        let pad = " ".repeat(1900);
        s.write_all(format!("{{\"req\":\"check\"{pad}}}\n").as_bytes())
            .unwrap();
        assert!(read_reply(&s).unwrap().ok);

        // En för stor rad (utan radbrytning, så att servern inte kan fastna på den) nekas.
        let mut s = UnixStream::connect(&path).unwrap();
        s.write_all(&vec![b'a'; 100_000]).ok();
        let r = read_reply(&s).expect("felsvar");
        assert!(!r.ok && r.message.contains("för stor"), "{r:?}");
        // Anslutningen är stängd efteråt.
        let mut rest = String::new();
        assert_eq!(BufReader::new(s).read_line(&mut rest).unwrap_or(0), 0);

        // En ny klient fungerar fortfarande.
        let r = call(&Request::Check, Duration::from_secs(5)).unwrap();
        assert!(r.ok);

        stop.store(true, Ordering::SeqCst);
        drop(h.join().unwrap());
        cleanup(&path);
    }

    #[test]
    fn too_many_clients_are_refused_and_slots_are_freed() {
        let _g = test_env_lock();
        let path = temp_sock("clients");
        unsafe { std::env::set_var(SOCKET_ENV, &path) };
        let server = ControlServer::start_with(Limits {
            max_clients: 2,
            ..Limits::default()
        })
        .unwrap();
        let (stop, h) = answer(server);

        let a = UnixStream::connect(&path).unwrap();
        let b = UnixStream::connect(&path).unwrap();
        // Låt servern hinna räkna dem.
        std::thread::sleep(Duration::from_millis(100));
        let c = UnixStream::connect(&path).unwrap();
        let r = read_reply(&c).expect("felsvar");
        assert!(!r.ok && r.message.contains("För många"), "{r:?}");

        // Fortfarande fungerande: a och b kan använda sina platser.
        let mut a2 = a.try_clone().unwrap();
        a2.write_all(b"{\"req\":\"check\"}\n").unwrap();
        assert!(read_reply(&a).unwrap().ok);

        // När en klient går är platsen ledig igen.
        drop(a);
        drop(a2);
        drop(b);
        std::thread::sleep(Duration::from_millis(200));
        let r = call(&Request::Check, Duration::from_secs(5)).unwrap();
        assert!(r.ok);

        stop.store(true, Ordering::SeqCst);
        let server = h.join().unwrap();
        // Klienten får svaret strax innan servern lämnar tillbaka platsen.
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while server.clients() > 0 && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(server.clients(), 0);
        drop(server);
        cleanup(&path);
    }

    #[test]
    fn idle_client_times_out() {
        let _g = test_env_lock();
        let path = temp_sock("idle");
        unsafe { std::env::set_var(SOCKET_ENV, &path) };
        let server = ControlServer::start_with(Limits {
            read_timeout: Duration::from_millis(200),
            ..Limits::default()
        })
        .unwrap();
        let (stop, h) = answer(server);

        let mut s = UnixStream::connect(&path).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Skickar bara halva raden och tystnar.
        s.write_all(b"{\"req\":").unwrap();
        let t = std::time::Instant::now();
        let r = read_reply(&s).expect("felsvar");
        assert!(!r.ok && r.message.contains("i tid"), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(3));

        stop.store(true, Ordering::SeqCst);
        drop(h.join().unwrap());
        cleanup(&path);
    }
}
