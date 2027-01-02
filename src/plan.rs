//! Översätter en topologi till de kommandon som bygger (och river) nätet.
//!
//! Kommandona är samma som i labbarna (`ip netns add`, `ip link add ... type
//! veth`, `ovs-vsctl add-port`, `ip link add ... type vxlan` ...), så att
//! användaren kan läsa dem och köra dem själv som ett skalskript.

use std::collections::HashSet;

use crate::ad;
use crate::bond::{self, BondMode};
use crate::bondwatch;
use crate::cloud::{self, Overlay};
use crate::container;
use crate::dhclient;
use crate::dhcp;
use crate::dmvpn;
use crate::dns;
use crate::dnssec;
use crate::dot1x;
use crate::eigrp;
use crate::evpn;
use crate::evpn_gw;
use crate::fileserver;
use crate::frr;
use crate::gre;
use crate::hsrp;
use crate::ids;
use crate::ipsec;
use crate::k8s;
use crate::ldap;
use crate::lldp;
use crate::macsec;
use crate::mail;
use crate::matvarden::{self, grafana};
use crate::mcast;
use crate::mlag;
use crate::model::{
    Auto6, Endpoint, Iface, LinkId, Node, NodeId, NodeKind, PortSecurityAction, ServiceEngine, Topology,
    VlanMode, Vxlan, is_v6,
};
use crate::nat64;
use crate::netem;
use crate::ntp;
use crate::pd;
use crate::portsecurity;
use crate::pppoe;
use crate::pxe;
use crate::qinq;
use crate::radius;
use crate::rstpd;
use crate::sdwan;
use crate::services;
use crate::snoop;
use crate::span;
use crate::stp;
use crate::syslog;
use crate::voip;
use crate::vpn;
use crate::vrf;
use crate::vrrp;
use crate::wan;
use crate::webcert;
use crate::wifi;
use crate::wifi_enterprise;
use crate::wifi_roam;
use crate::zerotrust;
use crate::{aws, azure};

/// Slag av resurs i kärnan (eller på disk) som ett kommando skapar, ändrar eller tar bort.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum ResKind {
    Namespace,
    /// Ett gränssnitt (veth-ände, VXLAN, WireGuard, VLAN-undergränssnitt ...).
    Link,
    /// En Linuxbrygga.
    Bridge,
    OvsBridge,
    OvsPort,
    Tap,
    Address,
    Route,
    Sysctl,
    /// En bakgrundsprocess (dnsmasq, DHCP-klient ...).
    Process,
    Nft,
    File,
    /// En Docker- eller Podman-container.
    Container,
}

impl ResKind {
    /// Svensk etikett, t.ex. "namnrymd".
    pub fn label(self) -> &'static str {
        match self {
            ResKind::Namespace => "namnrymd",
            ResKind::Link => "gränssnitt",
            ResKind::Bridge => "brygga",
            ResKind::OvsBridge => "OVS-brygga",
            ResKind::OvsPort => "OVS-port",
            ResKind::Tap => "TAP",
            ResKind::Address => "adress",
            ResKind::Route => "rutt",
            ResKind::Sysctl => "systeminställning",
            ResKind::Process => "process",
            ResKind::Nft => "brandvägg",
            ResKind::File => "fil",
            ResKind::Container => "container",
        }
    }
}

/// Resursen ett kommando gäller. `ns` är namnrymden den ligger i (`None` = datorns egen).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Resource {
    pub kind: ResKind,
    pub name: String,
    pub ns: Option<String>,
}

impl Resource {
    pub fn new(kind: ResKind, name: &str, ns: Option<&str>) -> Resource {
        Resource {
            kind,
            name: name.to_string(),
            ns: ns.map(String::from),
        }
    }

    /// Läsbar rad: "brygga br0" eller "gränssnitt eth0 (i pc1)".
    pub fn label(&self) -> String {
        match &self.ns {
            Some(ns) => format!("{} {} (i {ns})", self.kind.label(), self.name),
            None => format!("{} {}", self.kind.label(), self.name),
        }
    }

    /// Ligger resursen i datorns egen namnrymd?
    pub fn in_host(&self) -> bool {
        self.ns.is_none()
    }
}

/// Vad ett kommando gör med sin resurs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Effect {
    Create,
    #[default]
    Change,
    Delete,
    Read,
}

impl Effect {
    pub fn label(self) -> &'static str {
        match self {
            Effect::Create => "skapas",
            Effect::Change => "ändras",
            Effect::Delete => "tas bort",
            Effect::Read => "läses",
        }
    }
}

/// Ett kommando, som en argumentlista (ingen skalsyntax).
///
/// `res`, `effect` och `undo` fylls i av `annotate::annotate` när planen byggts:
/// vilken resurs kommandot rör, vad det gör med den och kommandot som
/// ångrar det. `undo` är `None` när det inte behövs (resursen ligger i en
/// namnrymd som planen själv skapar och som tas bort vid ångring) eller inte går.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cmd {
    pub argv: Vec<String>,
    /// Datorn kommandot körs på i ett labb på flera datorer (0 = den här),
    /// se `crate::machines`. `None` = labbet har bara en dator.
    pub machine: Option<u32>,
    /// Fel ignoreras (används vid nedrivning och för `sysctl` som kanske saknas).
    pub ignore_error: bool,
    /// Kommandot som ångrar det här (körs bakvänt vid återställning).
    pub undo: Option<Vec<String>>,
    pub res: Option<Resource>,
    /// Fler resurser samma kommando skapar (andra änden av ett veth-par).
    pub also: Vec<Resource>,
    pub effect: Effect,
}

impl Cmd {
    pub fn new(argv: Vec<String>) -> Cmd {
        Cmd {
            machine: None,
            argv,
            ignore_error: false,
            undo: None,
            res: None,
            also: Vec::new(),
            effect: Effect::Change,
        }
    }

    /// Ett läsande kommando (för avläsning av nuläget).
    pub fn read(argv: Vec<String>) -> Cmd {
        Cmd {
            effect: Effect::Read,
            ..Cmd::new(argv)
        }
    }
}

/// En grupp kommandon med en rubrik, t.ex. "Namnrymder" eller "Kablar".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub title: String,
    pub cmds: Vec<Cmd>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<Step>,
    /// Bara för `diff_plan`: kommandona som bygger upp igen det som diffen
    /// tog bort, så att en misslyckad uppdatering kan återställa det gamla
    /// tillståndet (se `backend::NetworkBackend::rollback`). Körs inte vid vanlig körning.
    pub restore: Vec<Step>,
}

#[derive(Clone, Debug, Default)]
pub struct PlanOptions {
    /// Användaren som ska äga TAP-gränssnitt i värdens namnrymd
    /// (`ip tuntap add ... user <uid>`), så att QEMU kan köras utan root.
    pub tap_owner_uid: Option<u32>,
    /// Bygg Open vSwitch-bryggor med datapath i användarläge
    /// (`datapath_type=netdev`). Behövs när kärnan saknar modulen
    /// `openvswitch`; se `ovs_needs_userspace`.
    pub ovs_userspace: bool,
    /// Bygg WireGuard (till Azure-VM:ar) med `wireguard-go` i stället för
    /// kärnmodulen; se `wg_needs_userspace`.
    pub wg_userspace: bool,
    /// Kärnan saknar `sch_netem`: kabelegenskaperna hoppas över (`validate`
    /// varnar) i stället för att bygget misslyckas.
    pub no_netem: bool,
    /// Märk det som skapas med den här texten (`ip link set dev X alias TEXT`,
    /// `external_ids:natlabb=...` i Open vSwitch) så att nedrivningen bara rör
    /// Nätlabbs egna saker. `None` märker inget (tester, äldre labb).
    pub mark: Option<String>,
    /// Labbets nyckel (`journal::lab_key`), som namnger mappen för sparade data
    /// när en tjänst saknar `data_id` (se `crate::svcdata`).
    pub data_lab: String,
    /// VPN-nycklar skapade i förväg, så att datorernas delplaner delar dem.
    pub keys: Option<std::sync::Arc<crate::machines::SharedKeys>>,
}

impl PlanOptions {
    /// Standardval för den här datorn: TAP-ägare från `owner` och OVS i
    /// användarläge om kärnmodulen saknas.
    pub fn detect(owner: Option<u32>) -> PlanOptions {
        PlanOptions {
            tap_owner_uid: owner,
            ovs_userspace: ovs_needs_userspace(),
            wg_userspace: wg_needs_userspace(),
            no_netem: !netem::kernel_has_netem(),
            mark: Some(crate::annotate::MARK.to_string()),
            data_lab: String::new(),
            keys: None,
        }
    }

    pub fn with_data_lab(mut self, key: &str) -> PlanOptions {
        self.data_lab = key.to_string();
        self
    }

    /// Märk med labbets namn (`natlabb:NAMN`) i stället för bara `natlabb`.
    pub fn with_lab(mut self, lab: &str) -> PlanOptions {
        let clean: String = lab
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .take(40)
            .collect();
        self.mark = Some(if clean.is_empty() {
            crate::annotate::MARK.to_string()
        } else {
            format!("{}:{clean}", crate::annotate::MARK)
        });
        self
    }
}

/// Saknar kärnan Open vSwitch-modulen? `ovs-vswitchd` laddar den när
/// tjänsten startar, så finns den inte i `/sys/module` nu går det inte att
/// skapa bryggor med kärnans datapath, men användarläget fungerar.
pub fn ovs_needs_userspace() -> bool {
    !std::path::Path::new("/sys/module/openvswitch").exists()
}

/// Saknar kärnan WireGuard? Då används `wireguard-go`. Modulen räknas som
/// tillgänglig om den redan är laddad eller `modprobe` kan hitta den.
pub fn wg_needs_userspace() -> bool {
    if std::path::Path::new("/sys/module/wireguard").exists() {
        return false;
    }
    !std::process::Command::new("modprobe")
        .args(["-n", "wireguard"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Plan {
    pub fn cmds(&self) -> impl Iterator<Item = &Cmd> {
        self.steps.iter().flat_map(|s| s.cmds.iter())
    }
}

fn cmd(args: &[&str]) -> Cmd {
    Cmd::new(args.iter().map(|s| s.to_string()).collect())
}

fn cmd_v(argv: Vec<String>) -> Cmd {
    Cmd::new(argv)
}

fn ign(mut c: Cmd) -> Cmd {
    c.ignore_error = true;
    c
}

/// `ip netns exec NS` framför kommandot om det ska köras i en namnrymd.
fn in_ns(ns: Option<&str>, args: &[&str]) -> Cmd {
    let mut argv: Vec<String> = Vec::new();
    if let Some(ns) = ns {
        argv.extend(["ip", "netns", "exec", ns].map(String::from));
    }
    argv.extend(args.iter().map(|s| s.to_string()));
    cmd_v(argv)
}

/// Som `in_ns` men med en färdig argumentlista.
fn in_ns_v(ns: Option<&str>, args: Vec<String>) -> Cmd {
    let mut argv: Vec<String> = Vec::new();
    if let Some(ns) = ns {
        argv.extend(["ip", "netns", "exec", ns].map(String::from));
    }
    argv.extend(args);
    cmd_v(argv)
}

/// Gränssnitt (som de heter i nodens namnrymd) som ska ha en DHCP-klient.
/// Bara noder med egen namnrymd; datorns egen namnrymd rörs inte.
fn dhcp_client_ifaces(t: &Topology, n: &Node) -> Vec<String> {
    if !n.creates_netns() {
        return Vec::new();
    }
    t.links_of(n.id)
        .filter_map(|l| {
            let (me, other) = l.ends_for(n.id)?;
            if !me.iface.dhcp {
                return None;
            }
            Some(t.placement(me, other)?.ifname)
        })
        .collect()
}

/// Noders gränssnitt (med namnet i kärnan) som tar emot router advertisements.
fn auto6_ifaces(t: &Topology, n: &Node) -> Vec<(String, Auto6)> {
    if !t.ipv6_on(n.id) {
        return Vec::new();
    }
    t.links_of(n.id)
        .filter_map(|l| {
            let (me, other) = l.ends_for(n.id)?;
            if me.iface.auto6.is_off() {
                return None;
            }
            Some((t.placement(me, other)?.ifname, me.iface.auto6))
        })
        .collect()
}

/// Kör noden några DHCP-processer (server, relä eller klient), eller tar
/// den emot router advertisements?
fn has_dhcp(t: &Topology, n: &Node) -> bool {
    n.creates_netns()
        && (!n.ns.dhcp_servers.is_empty()
            || n.ns.dhcp_relay.is_some()
            || (t.ipv6_on(n.id) && !n.ns.ra.is_empty())
            || !auto6_ifaces(t, n).is_empty()
            || !dhcp_client_ifaces(t, n).is_empty())
}

/// Gränssnittets första globala IPv6-adress (med prefix).
fn iface_cidr6(t: &Topology, n: &Node, ifname: &str) -> Option<String> {
    let global = |v: &[String]| {
        v.iter()
            .map(|a| a.trim())
            .find(|a| dhcp::split_cidr6(a).is_some_and(|(ip, _)| !ip.is_unicast_link_local()))
            .map(String::from)
    };
    t.links_of(n.id).find_map(|l| {
        let (me, other) = l.ends_for(n.id)?;
        let p = t.placement(me, other)?;
        if p.ifname == ifname {
            return global(&me.iface.addrs);
        }
        me.iface
            .vlans
            .iter()
            .find(|sub| sub.name(&p.ifname) == ifname)
            .and_then(|sub| global(&sub.addrs))
    })
}

/// Kör noden några tjänster (t.ex. en webbserver), en tidssynk eller en loggsändare?
fn has_services(n: &Node) -> bool {
    if (n.ns.phone.is_some() || n.ns.iot.is_some() || crate::modbus::on_node(n)) && n.netns().is_some() {
        return true;
    }
    n.creates_netns()
        && (!n.ns.services.is_empty()
            || !n.ns.ntp_servers.is_empty()
            || !n.ns.syslog_server.is_empty()
            // Portalens filer ligger i nodens tjänstemapp.
            || crate::gastportal::enabled(n))
}

/// Första adressen (med prefix) på gränssnittet `ifname` i noden, även för
/// VLAN-subgränssnitt.
fn iface_cidr(t: &Topology, n: &Node, ifname: &str) -> Option<String> {
    for l in t.links_of(n.id) {
        let Some((me, other)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(p) = t.placement(me, other) else { continue };
        let first = |v: &[String]| {
            v.iter()
                .map(|a| a.trim())
                .find(|a| !a.is_empty())
                .map(String::from)
        };
        if p.ifname == ifname
            && let Some(a) = first(&me.iface.addrs)
        {
            return Some(a);
        }
        for sub in &me.iface.vlans {
            if sub.name(&p.ifname) == ifname
                && let Some(a) = first(&sub.addrs)
            {
                return Some(a);
            }
        }
    }
    None
}

fn step(title: &str, cmds: Vec<Cmd>) -> Option<Step> {
    if cmds.is_empty() {
        None
    } else {
        Some(Step {
            title: title.to_string(),
            cmds,
        })
    }
}

/// Ett gränssnitt i kärnan som skapas eller flyttas av en länk, med den
/// `Iface` vars inställningar (adresser, brygga, VLAN) gäller för det.
struct KIface<'a> {
    ns: Option<String>,
    name: String,
    cfg: &'a Iface,
    /// Noden som äger inställningarna.
    node: NodeId,
}

enum LinkKind<'a> {
    /// Veth-par: (ände, motsatt ände) för båda sidor.
    Veth(&'a Endpoint, &'a Endpoint),
    /// Ett enda gränssnitt (TAP eller befintligt kort) hos `owner`.
    Single {
        owner: &'a Endpoint,
        single: &'a Endpoint,
    },
    /// Två enkelgränssnittsnoder emellan: ingenting att skapa.
    None,
}

fn classify<'a>(t: &Topology, a: &'a Endpoint, b: &'a Endpoint) -> LinkKind<'a> {
    // En trådlös länk är ingen kabel; korten byggs för sig.
    if a.iface.wifi.is_some() || b.iface.wifi.is_some() {
        return LinkKind::None;
    }
    let single = |e: &Endpoint| t.node(e.node).is_some_and(|n| n.kind.is_single_iface());
    match (single(a), single(b)) {
        (false, false) => LinkKind::Veth(a, b),
        (false, true) => LinkKind::Single { owner: a, single: b },
        (true, false) => LinkKind::Single { owner: b, single: a },
        (true, true) => LinkKind::None,
    }
}

fn is_container(t: &Topology, e: &Endpoint) -> bool {
    t.node(e.node).is_some_and(|n| n.attaches_netns())
}

fn is_kind(t: &Topology, e: &Endpoint, k: NodeKind) -> bool {
    t.node(e.node).is_some_and(|n| n.kind == k)
}

/// `tag=N` eller `trunks=a,b` för en port i Open vSwitch.
fn vlan_arg(v: &VlanMode) -> Option<String> {
    match v {
        VlanMode::None => None,
        VlanMode::Access(t) => Some(format!("tag={t}")),
        VlanMode::Trunk(l) if !l.is_empty() => {
            let l: Vec<String> = l.iter().map(|x| x.to_string()).collect();
            Some(format!("trunks={}", l.join(",")))
        }
        VlanMode::Trunk(_) => None,
    }
}

/// En port med röst-VLAN i Open vSwitch (ur `voip::effective`): portens VLAN
/// otaggat och röst-VLAN:et taggat.
fn voice_args(cfg: &Iface) -> Option<[String; 3]> {
    let voice = cfg.voice_vlan?;
    let data = cfg.native_vlan?;
    matches!(cfg.vlan, VlanMode::Trunk(_)).then(|| {
        [
            format!("tag={data}"),
            format!("trunks={voice}"),
            "vlan_mode=native-untagged".to_string(),
        ]
    })
}

/// Kan den gamla kabeln få de nya MACsec-nycklarna utan att byggas om?
/// Bara med MKA: fasta nycklar får inte börja om på ramnummer ett.
fn rekey(old: &crate::model::Link, new: &crate::model::Link) -> bool {
    matches!((&old.macsec, &new.macsec), (Some(a), Some(b)) if a.cipher.mka() && b.cipher.mka())
}

/// `macsec`-enheterna ovanpå veth-ändarna, och veth-ändarnas inställningar.
fn macsec_devices(
    t: &Topology,
    l: &crate::model::Link,
    ends: &[macsec::End],
    opts: &PlanOptions,
) -> Vec<Cmd> {
    let mut c = Vec::new();
    let Some(m) = macsec::of(t, l) else { return c };
    let outer = macsec::underlay_mtu(t, l).to_string();
    for e in ends {
        let ns = e.ns.as_deref();
        // Ingen länklokal adress på veth-änden: på kabeln går bara krypterat.
        c.push(ign(in_ns(
            ns,
            &["ip", "link", "set", &e.under, "addrgenmode", "none"],
        )));
        if let Some(mac) = macsec::mac(t, l, e.a) {
            c.push(in_ns(ns, &["ip", "link", "set", &e.under, "address", &mac]));
        }
        c.push(in_ns(ns, &["ip", "link", "set", &e.under, "mtu", &outer]));
        let mut a = vec![
            "ip",
            "link",
            "add",
            "link",
            &e.under,
            "name",
            &e.dev,
            "type",
            "macsec",
            "port",
            "1",
            "cipher",
            m.cipher.name(),
            "encrypt",
            if m.encrypt { "on" } else { "off" },
            "replay",
        ];
        let window = m.window.to_string();
        if m.replay {
            a.extend(["on", "window", &window]);
        } else {
            a.push("off");
        }
        c.push(in_ns(ns, &a));
        c.push(in_ns(
            ns,
            &["ip", "link", "set", &e.dev, "mtu", &e.mtu.to_string()],
        ));
        // Stängs porten av MKA ska dess IPv6-adresser finnas kvar.
        if ns.is_some() {
            let key = format!("net.ipv6.conf.{}.keep_addr_on_down=1", e.dev.replace('.', "/"));
            c.push(ign(in_ns(ns, &["sysctl", "-w", &key])));
        }
        if e.up {
            c.push(in_ns(ns, &["ip", "link", "set", &e.under, "up"]));
        }
        if opts.ovs_userspace && ns.is_some() && t.nodes.iter().any(|n| n.kind == NodeKind::OvsSwitch) {
            c.push(ign(in_ns(ns, &["ethtool", "-K", &e.under, "tx", "off"])));
        }
    }
    c
}

/// Nycklarna och MKA för kablarna i urvalet, och sedan väntan på att de ska
/// bli klara.
fn macsec_up(t: &Topology, sel: &Sel) -> (Vec<Cmd>, Vec<Cmd>) {
    let (mut start, mut wait) = (Vec::new(), Vec::new());
    for l in t
        .links
        .iter()
        .filter(|l| sel.link(l.id) || sel.macsec.contains(&l.id))
    {
        let Some(m) = macsec::of(t, l) else { continue };
        let ends = macsec::ends(t, l);
        let secs = macsec::wait_secs(m, &ends);
        for e in &ends {
            let ns = e.ns.as_deref();
            if !m.cipher.mka() {
                let Some(peer) = macsec::mac(t, l, !e.a) else {
                    continue;
                };
                let batch = macsec::batch(&e.dev, m, e.a, &peer);
                start.push(cmd_v(macsec::setup_argv(&e.dir, "sa.batch", &batch)));
                start.push(in_ns_v(ns, macsec::apply_argv(&e.dir)));
                continue;
            }
            start.push(cmd_v(macsec::setup_argv(
                &e.dir,
                "wpa.conf",
                &macsec::conf(&e.dir, m, e.a),
            )));
            if e.up {
                start.push(in_ns_v(ns, macsec::start_argv(&e.dir, &e.under)));
                wait.push(in_ns_v(
                    ns,
                    macsec::wait_argv(&e.dir, &e.under, &e.dev, secs, ns.is_some()),
                ));
            }
        }
    }
    (start, wait)
}

/// Stoppar MACsec-programmen för kablarna i urvalet. En kabel som ligger kvar
/// men får nya nycklar behåller vakten för rutterna.
fn macsec_down(t: &Topology, sel: &Sel) -> Vec<Cmd> {
    let mut c = Vec::new();
    for l in t
        .links
        .iter()
        .filter(|l| sel.link(l.id) || sel.macsec.contains(&l.id))
    {
        let keep = !sel.link(l.id);
        for e in macsec::ends(t, l) {
            c.push(ign(in_ns_v(e.ns.as_deref(), macsec::stop_argv(&e.dir, !keep))));
            if !keep {
                c.push(ign(cmd(&["rm", "-rf", &e.dir])));
            }
        }
    }
    if !c.is_empty()
        && t.links
            .iter()
            .all(|l| macsec::of(t, l).is_none() || sel.link(l.id))
    {
        c.push(ign(cmd(&["rm", "-rf", macsec::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    c
}

/// Kommandona som ger porten `port` dess VLAN i en Linuxbrygga med
/// `vlan_filtering 1`: `bridge vlan add ... pvid untagged|(taggat)`.
///
/// Accessportens `pvid` gör att ramar utan tagg hör till VLAN:et, och ett
/// native-VLAN gör samma sak på en trunk. Övriga VLAN på trunken bärs taggade.
/// Standardportens VLAN 1 (otaggat) tas bort när det inte ska vara kvar, så att
/// bara de inställda VLAN:en släpps in.
fn bridge_vlan_cmds(port: &str, vlan: &VlanMode, native: Option<u16>) -> Vec<Cmd> {
    let mut c = Vec::new();
    let add = |c: &mut Vec<Cmd>, vid: u16, extra: &[&str]| {
        let id = vid.to_string();
        let mut a = vec!["bridge", "vlan", "add", "dev", port, "vid", &id];
        a.extend(extra);
        c.push(cmd(&a));
    };
    match vlan {
        VlanMode::None => {}
        VlanMode::Access(vid) => {
            if *vid != 1 {
                c.push(cmd(&["bridge", "vlan", "del", "dev", port, "vid", "1"]));
            }
            add(&mut c, *vid, &["pvid", "untagged"]);
        }
        VlanMode::Trunk(ids) if !ids.is_empty() => {
            // Ett native-VLAN bärs otaggat och får därför inte också vara taggat.
            let tagged: Vec<u16> = ids.iter().copied().filter(|v| Some(*v) != native).collect();
            if !tagged.contains(&1) && native != Some(1) {
                c.push(cmd(&["bridge", "vlan", "del", "dev", port, "vid", "1"]));
            }
            for vid in tagged {
                add(&mut c, vid, &[]);
            }
            if let Some(n) = native {
                add(&mut c, n, &["pvid", "untagged"]);
            }
        }
        VlanMode::Trunk(_) => {}
    }
    c
}

/// Har gränssnittet något VLAN som Linuxbryggan måste filtrera på?
fn vlan_filtering(cfg: &Iface) -> bool {
    match &cfg.vlan {
        VlanMode::None => false,
        VlanMode::Access(_) => true,
        VlanMode::Trunk(ids) => !ids.is_empty(),
    }
}

/// `ip link add name VX type vxlan ...`; `dev` utelämnas om den är tom.
fn vxlan_add(ns: Option<&str>, v: &Vxlan) -> Cmd {
    let (vni, port) = (v.vni.to_string(), v.dstport.to_string());
    let mut a = vec![
        "ip", "link", "add", "name", &v.name, "type", "vxlan", "id", &vni, "dstport", &port, "local",
        &v.local, "remote", &v.remote,
    ];
    if !v.dev.trim().is_empty() {
        a.extend(["dev", v.dev.trim()]);
    }
    in_ns(ns, &a)
}

/// Behöver värden en brygga? Bara om något kopplas till den.
fn needs_bridge(t: &Topology, n: &Node) -> bool {
    n.kind == NodeKind::Host
        && (wifi::ap(n).is_some()
            || n.ns.vxlans.iter().any(|v| v.bridged)
            || t.links_of(n.id)
                .any(|l| !l.is_radio() && l.ends_for(n.id).is_some_and(|(me, _)| me.iface.bridged)))
}

fn is_root_host(n: &Node) -> bool {
    n.kind == NodeKind::Host && n.ns.in_root
}

/// En molnnod vars tunnel ska byggas: förberedd (nycklar utbytta) och med
/// exakt en kabel till en nod med eget gränssnitt. Ger kabeln och overlay-adresserna.
fn cloud_active(t: &Topology, n: &Node) -> Option<(LinkId, Overlay)> {
    if !n.cloud().is_some_and(|c| c.connected) {
        return None;
    }
    let mut links = t.links_of(n.id).filter(|l| l.a.node != l.b.node);
    let l = links.next()?;
    if links.next().is_some() {
        return None;
    }
    if t.node(l.other(n.id)).is_none_or(|p| p.kind.is_single_iface()) {
        return None;
    }
    Some((l.id, cloud::overlay(t, n.id)?))
}

/// Var den här datorns privata nyckel för molnnoden ligger.
fn cloud_key_path(n: &Node) -> std::path::PathBuf {
    match n.kind {
        NodeKind::Aws => aws::local_key_path(&n.aws),
        _ => azure::local_key_path(&n.azure),
    }
}

/// Kommandona som skapar WireGuard och VXLAN mot en molnmaskin. VXLAN-enheten
/// `vx` hamnar sedan där en TAP skulle ha hamnat (se "Kablar" och "Gränssnitt").
fn cloud_cmds(opts: &PlanOptions, n: &Node, ov: &Overlay, vx: &str) -> Vec<Cmd> {
    let wg = ov.local_wg.as_str();
    let key = cloud_key_path(n);
    let Some(remote) = n.cloud() else {
        return Vec::new();
    };
    let mut c = Vec::new();
    if opts.wg_userspace {
        c.push(cmd(&["wireguard-go", wg]));
    } else {
        c.push(cmd(&["ip", "link", "add", "name", wg, "type", "wireguard"]));
    }
    c.push(cmd_v(vec![
        "wg".into(),
        "set".into(),
        wg.into(),
        "private-key".into(),
        key.to_string_lossy().into_owned(),
        "peer".into(),
        remote.remote_pubkey.to_string(),
        "endpoint".into(),
        format!("{}:{}", remote.public_ip, ov.port),
        "allowed-ips".into(),
        format!("{}/32", ov.remote),
        "persistent-keepalive".into(),
        "25".into(),
    ]));
    c.push(cmd_v(vec![
        "ip".into(),
        "addr".into(),
        "add".into(),
        format!("{}/{}", ov.local, ov.prefix),
        "dev".into(),
        wg.into(),
    ]));
    c.push(cmd(&["ip", "link", "set", wg, "up"]));
    c.push(cmd_v(vec![
        "ip".into(),
        "link".into(),
        "add".into(),
        "name".into(),
        vx.into(),
        "type".into(),
        "vxlan".into(),
        "id".into(),
        ov.vni.to_string(),
        "local".into(),
        ov.local.clone(),
        "remote".into(),
        ov.remote.clone(),
        "dstport".into(),
        "4789".into(),
        "dev".into(),
        wg.into(),
    ]));
    c.push(cmd_v(vec![
        "ip".into(),
        "link".into(),
        "set".into(),
        vx.into(),
        "mtu".into(),
        cloud::VX_MTU.to_string(),
    ]));
    c
}

/// `ip addr add` för en adress. IPv6 hoppas över där IPv6 är avstängt
/// (kärnan skulle avbryta bygget; `validate` varnar) och läggs annars utan
/// grannkontroll, så att den går att använda direkt.
fn addr_add(ns: Option<&str>, addr: &str, dev: &str, no_v6: bool) -> Option<Cmd> {
    let a = addr.trim();
    if a.is_empty() || (no_v6 && is_v6(a)) {
        return None;
    }
    let mut args = vec!["ip", "addr", "add", a, "dev", dev];
    if is_v6(a) {
        args.push("nodad");
    }
    Some(in_ns(ns, &args))
}

/// Kommandona som bygger hela topologin från noll.
/// Kontrollen som läggs allra först när planen bygger något trådlöst:
/// saknas modulen eller programmen har ingenting hunnit ändras.
fn wifi_preflight(steps: &mut Vec<Step>) {
    let starts = |c: &Cmd| c.argv.iter().any(|a| a == wifi::AP_NAME);
    if steps.iter().any(|s| s.cmds.iter().any(starts)) {
        let first = step("Kontroll av trådlöst", vec![cmd_v(wifi::preflight_argv())]);
        steps.splice(0..0, first);
    }
}

pub fn build_plan(t: &Topology, opts: &PlanOptions) -> Plan {
    if t.here.is_none() && crate::machines::used(t) {
        return crate::machines::build_plan(t, opts);
    }
    // Röst-VLAN och telefonernas VLAN-gränssnitt, se `voip::effective`.
    let t = &*voip::effective(t);
    let mut p = build_sel(t, opts, &Sel::all());
    wifi_preflight(&mut p.steps);
    crate::annotate::annotate(&mut p, &[t], opts.mark.as_deref());
    p
}

/// `build_plan`, men bara för de noder och länkar `sel` pekar ut.
fn build_sel(phys: &Topology, opts: &PlanOptions, sel: &Sel) -> Plan {
    let sel = &sel.here(phys);
    let mut steps = Vec::new();
    // Kablarna och deras köer byggs från `phys`. Allt annat ser varje bond som
    // en enda kabel med bondets gränssnitt.
    let logical = bond::logical(phys);
    let t: &Topology = &logical;
    let bonds: Vec<bond::Group> = bond::groups(phys)
        .into_iter()
        .filter(|g| sel.link(g.primary()))
        .collect();
    // Kabeländarna som går in i ett bond (switchens portar i aktiv/reserv mot
    // två switchar gör det inte).
    let bonded_ends: HashSet<(LinkId, NodeId)> = bonds
        .iter()
        .flat_map(|g| bond::parts(phys, g))
        .flat_map(|p| p.links.into_iter().map(move |l| (l, p.node)))
        .collect();

    // Containrar som Nätlabb skapar (befintliga kopplas bara in, se "Namnrymder").
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.attaches_netns() && !n.container.existing && sel.node(n.id) && k8s::of(n).is_none())
    {
        if n.container.grafana {
            // Utan motor byggs noden som en tom namnrymd (validate säger till).
            if grafana::engine_ok(n.container.engine) {
                let url = grafana::data_source(t, n).unwrap_or_else(|| "http://127.0.0.1:9090".into());
                c.push(cmd_v(grafana::prepare_argv(&n.name, &url)));
                c.push(cmd_v(container::pull_argv(n.container.engine, grafana::IMAGE)));
                c.push(cmd_v(grafana::run_for(n, opts.mark.as_deref())));
            }
            continue;
        }
        c.push(cmd_v(container::pull_argv(
            n.container.engine,
            n.container.image.trim(),
        )));
        c.push(cmd_v(container::run_argv(n, opts.mark.as_deref())));
    }
    steps.extend(step("Containrar", c));
    steps.extend(step("Kubernetes-noder", k8s_up(t, opts, sel)));

    // Namnrymder
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns() && sel.node(n.id)) {
        if n.attaches_netns() && (!n.container.grafana || grafana::engine_ok(n.container.engine)) {
            // Containerns egen namnrymd får nodens namn.
            c.push(cmd_v(container::attach_argv(n)));
        } else {
            c.push(cmd(&["ip", "netns", "add", &n.name]));
        }
        c.push(in_ns(Some(&n.name), &["ip", "link", "set", "lo", "up"]));
        if n.ns.disable_ipv6 {
            // Kärnor utan IPv6 saknar nyckeln.
            c.push(ign(in_ns(
                Some(&n.name),
                &[
                    "sysctl",
                    "-w",
                    "net.ipv6.conf.all.disable_ipv6=1",
                    "net.ipv6.conf.default.disable_ipv6=1",
                ],
            )));
        } else if t.ipv6_on(n.id) {
            // Utan grannkontroll (DAD) går adresserna att använda direkt, så att
            // tjänster och ping fungerar så snart nätet är byggt.
            c.push(in_ns(
                Some(&n.name),
                &[
                    "sysctl",
                    "-w",
                    "net.ipv6.conf.all.disable_ipv6=0",
                    "net.ipv6.conf.default.disable_ipv6=0",
                    "net.ipv6.conf.default.accept_dad=0",
                ],
            ));
        }
    }
    steps.extend(step("Namnrymder", c));

    // VRF:erna finns och är uppe innan gränssnitten läggs under dem.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns() && sel.node(n.id)) {
        for a in vrf::create_argv(n, t.ipv6_on(n.id)) {
            c.push(in_ns_v(n.netns(), a));
        }
    }
    steps.extend(step("VRF", c));

    // Nodernas egen resolv.conf under /etc/netns. `ip netns exec` monterar den
    // över /etc/resolv.conf i namnrymden; datorns egen fil rörs aldrig.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns() && sel.node(n.id)) {
        let servers = crate::kryptdns::resolv_servers(n);
        if let Some(a) = dns::resolv_argv(&n.name, &servers) {
            c.push(cmd_v(a));
        }
        if let Some(a) = dns::search_argv(&n.name, &servers, &n.ns.domain_name) {
            c.push(cmd_v(a));
        }
    }
    // Datorer i en domän får en krb5.conf.
    for n in t.nodes.iter().filter(|n| n.creates_netns() && sel.node(n.id)) {
        if let Some(a) = ad::client_argv(t, n) {
            c.push(cmd_v(a));
        }
    }
    steps.extend(step("DNS", c));

    // Switchar och bryggor
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| sel.node(n.id)) {
        match n.kind {
            NodeKind::Switch => {
                let mut a = vec!["ip", "link", "add", "name", &n.name, "type", "bridge"];
                let extra = stp::bridge_args(&n.switch);
                a.extend(extra.iter().map(String::as_str));
                if qinq::applies(n) {
                    a.extend(["vlan_protocol", "802.1ad"]);
                }
                c.push(cmd(&a));
                // RSTP:s spärr finns innan några portar kopplas in.
                if rstpd::applies(n) {
                    c.push(cmd(&["nft", &rstpd::script(n.id, &n.name)]));
                }
                // MST går bara att slå på innan någon port har VLAN.
                if rstpd::applies(n) && n.switch.mstp.is_some() {
                    c.push(cmd(&[
                        "ip",
                        "link",
                        "set",
                        &n.name,
                        "type",
                        "bridge",
                        "vlan_filtering",
                        "1",
                    ]));
                    c.push(cmd_v(rstpd::mst_argv(&n.name)));
                }
                c.push(cmd(&["ip", "link", "set", &n.name, "up"]));
            }
            NodeKind::OvsSwitch => {
                // 802.1X i användarläge spärras av flöden, så bryggan får
                // aldrig falla tillbaka på vanlig switchning utan dem.
                let secure = opts.ovs_userspace && !dot1x::ports(t, n).is_empty();
                if opts.ovs_userspace {
                    let mut a = vec![
                        "ovs-vsctl",
                        "--may-exist",
                        "add-br",
                        &n.name,
                        "--",
                        "set",
                        "bridge",
                        &n.name,
                        "datapath_type=netdev",
                    ];
                    if secure {
                        a.push("fail_mode=secure");
                    }
                    c.push(cmd(&a));
                    if secure {
                        c.push(cmd(&["ovs-ofctl", "add-flow", &n.name, &dot1x::normal_flow()]));
                    }
                } else {
                    c.push(cmd(&["ovs-vsctl", "--may-exist", "add-br", &n.name]));
                }
                if n.switch.stp {
                    let mut a = vec!["ovs-vsctl", "set", "bridge", &n.name];
                    let extra = stp::ovs_bridge_args(&n.switch);
                    a.extend(extra.iter().map(String::as_str));
                    c.push(cmd(&a));
                }
                c.push(cmd(&["ip", "link", "set", &n.name, "up"]));
            }
            NodeKind::Host if needs_bridge(t, n) => {
                let br = n.ns.bridge_name();
                c.push(in_ns(
                    n.netns(),
                    &["ip", "link", "add", "name", br, "type", "bridge"],
                ));
                c.push(in_ns(n.netns(), &["ip", "link", "set", br, "up"]));
            }
            _ => {}
        }
    }
    steps.extend(step("Switchar och bryggor", c));

    // Snoopingens spärr på Linuxbryggorna finns innan portarna kopplas in.
    // Skriptet ersätter tabellen i ett svep, så en port är aldrig öppen.
    let c = phys
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Switch && snoop::applies(n) && sel.snoops(n.id))
        .map(|n| cmd(&["nft", &snoop::nft_script(phys, n)]))
        .collect();
    steps.extend(step(SNOOP_STEP, c));

    // 802.1X-portarna spärras innan kablarna kopplas in, även om inloggningen
    // inte kan startas.
    if sel.dot1x {
        steps.extend(step("802.1X-spärr", dot1x_guard(phys, NodeKind::Switch)));
    }

    // MLAG-filtret läggs också före kablarna, så att inget kommer fram dubbelt.
    if sel.mlag {
        steps.extend(step("MLAG-filter", mlag_filter(phys, false)));
    }

    // Molnet: WireGuard och VXLAN, som sedan placeras som en TAP under "Kablar".
    for kind in [NodeKind::Azure, NodeKind::Aws] {
        let mut c = Vec::new();
        let mut keys = Vec::new();
        for n in t.nodes.iter().filter(|n| n.kind == kind) {
            let Some((lid, ov)) = cloud_active(t, n) else {
                continue;
            };
            if !sel.link(lid) {
                continue;
            }
            let vx = t
                .link(lid)
                .and_then(|l| l.ends_for(n.id))
                .map(|(me, _)| me.iface.name.clone())
                .unwrap_or_default();
            keys.push(cloud_key_path(n).display().to_string());
            c.extend(cloud_cmds(opts, n, &ov, &vx));
        }
        let title = if kind == NodeKind::Aws {
            format!(
                "AWS-tunnlar (AWS-sidan sätts upp av Nätlabb med Anslut; privat nyckel: {})",
                keys.join(", ")
            )
        } else {
            format!(
                "Azure-tunnlar (Azure-sidan sätts upp av Nätlabb med Anslut; privat nyckel: {})",
                keys.join(", ")
            )
        };
        steps.extend(step(&title, c));
    }

    // Radiokorten skapas i accesspunktens namnrymd och flyttas sedan till
    // datorerna, så att datorns egna namnrymd aldrig ser dem. En roaminggrupps
    // kort skapas alla i den första accesspunktens namnrymd, så att de hör
    // varandra.
    let mut ifaces: Vec<KIface> = Vec::new();
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|_| sel.wifi) {
        let Some(cfg) = wifi::ap(n) else { continue };
        let ap_ns = Some(n.name.as_str());
        let lead = wifi_roam::leader(phys, n.id).map_or(n.name.as_str(), |l| l.name.as_str());
        let lead_ns = Some(lead);
        c.push(in_ns_v(lead_ns, wifi::radio_argv("add", &n.name)));
        if lead != n.name {
            c.push(in_ns_v(lead_ns, wifi::move_argv(&n.name, &n.name)));
        }
        c.push(in_ns_v(ap_ns, wifi::iface_argv(&n.name, wifi::AP_IFACE)));
        for s in wifi::stations(phys, n.id) {
            let ns = s.node.netns();
            c.push(in_ns_v(lead_ns, wifi::radio_argv("add", &s.node.name)));
            c.push(in_ns_v(lead_ns, wifi::move_argv(&s.node.name, &s.node.name)));
            c.push(in_ns_v(ns, wifi::iface_argv(&s.node.name, s.iface)));
            if let Some((ep, _)) = s.link.ends_for(s.node.id) {
                ifaces.push(KIface {
                    ns: ns.map(String::from),
                    name: s.iface.to_string(),
                    cfg: &ep.iface,
                    node: s.node.id,
                });
            }
        }
        // Varje VLAN bland näten får en egen brygga med taggade
        // undergränssnitt på kablarna.
        for vid in wifi_enterprise::vlans(t, cfg) {
            let br = cfg.vlan_bridge(vid);
            c.push(in_ns(
                ap_ns,
                &["ip", "link", "add", "name", &br, "type", "bridge"],
            ));
            c.push(in_ns(ap_ns, &["ip", "link", "set", &br, "up"]));
        }
    }
    steps.extend(step("Trådlösa radiokort", c));

    // Kablar
    let mut c = Vec::new();
    for l in phys.links.iter().filter(|l| sel.link(l.id)) {
        match classify(phys, &l.a, &l.b) {
            LinkKind::Veth(a, b) if crate::machines::cross(phys, l).is_some() => {
                // Kabeln går till en annan dator: bara den lokala änden, som
                // en VXLAN-enhet.
                let (e, peer) = if phys.is_here(a.node) { (a, b) } else { (b, a) };
                let Some(p) = phys.placement(e, peer) else {
                    continue;
                };
                c.push(cmd_v(crate::machines::tunnel_argv(
                    phys, l, e.node, peer.node, &p,
                )));
                ifaces.push(KIface {
                    ns: p.ns,
                    name: p.ifname,
                    cfg: &e.iface,
                    node: e.node,
                });
            }
            LinkKind::Veth(a, b) => {
                let (Some(pa), Some(pb)) = (phys.placement(a, b), phys.placement(b, a)) else {
                    continue;
                };
                // MACsec: veth-paret får egna namn, och portarnas namn går
                // till macsec-enheterna ovanpå.
                let mac_ends = macsec::ends(phys, l);
                let [na, nb] = match mac_ends.as_slice() {
                    [x, y] => [x.under.clone(), y.under.clone()],
                    _ => [pa.ifname.clone(), pb.ifname.clone()],
                };
                let mut argv: Vec<String> = ["ip", "link", "add", "name", &na].map(String::from).to_vec();
                if let Some(ns) = &pa.ns {
                    argv.extend(["netns".to_string(), ns.clone()]);
                }
                argv.extend(["type", "veth", "peer", "name", &nb].map(String::from));
                if let Some(ns) = &pb.ns {
                    argv.extend(["netns".to_string(), ns.clone()]);
                }
                c.push(cmd_v(argv));
                c.extend(macsec_devices(phys, l, &mac_ends, opts));
                // Ett bonds gränssnitt får sina inställningar på bondet.
                for (p, e) in [(pa, a), (pb, b)] {
                    if !bonded_ends.contains(&(l.id, e.node)) {
                        ifaces.push(KIface {
                            ns: p.ns,
                            name: p.ifname,
                            cfg: &e.iface,
                            node: e.node,
                        });
                    }
                }
            }
            LinkKind::Single { owner, single } => {
                let Some(p) = t.placement(owner, single) else {
                    continue;
                };
                // En molnnod utan byggd tunnel har inget gränssnitt att placera.
                if t.node(single.node)
                    .is_some_and(|n| n.kind.is_cloud() && cloud_active(t, n).is_none())
                {
                    continue;
                }
                if is_kind(t, single, NodeKind::Vm) {
                    let mut a = vec![
                        "ip".to_string(),
                        "tuntap".into(),
                        "add".into(),
                        "dev".into(),
                        p.ifname.clone(),
                        "mode".into(),
                        "tap".into(),
                    ];
                    if let (Some(uid), None) = (opts.tap_owner_uid, &p.ns) {
                        a.extend(["user".to_string(), uid.to_string()]);
                    }
                    c.push(cmd_v(a));
                }
                // Ett befintligt kort skapas inte, bara flyttas.
                if let Some(ns) = &p.ns {
                    c.push(cmd(&["ip", "link", "set", &p.ifname, "netns", ns]));
                }
                ifaces.push(KIface {
                    ns: p.ns,
                    name: p.ifname,
                    cfg: &owner.iface,
                    node: owner.node,
                });
            }
            LinkKind::None => {}
        }
    }
    steps.extend(step("Kablar", c));
    let (start, wait) = macsec_up(phys, sel);
    steps.extend(step("MACsec", start));
    steps.extend(step("MACsec: väntar på nycklarna", wait));
    if sel.mlag {
        steps.extend(step("MLAG-filter (Open vSwitch)", mlag_filter(phys, true)));
    }

    // Bond: enheten skapas (eller Open vSwitchs egen bond-port), och kablarna
    // läggs in medan de är nere.
    let mut c = Vec::new();
    // Kablarna i ett spärrat bond i Open vSwitch slås på efter sina flöden.
    let guarded: HashSet<String> = if sel.dot1x {
        t.nodes
            .iter()
            .filter(|n| n.kind == NodeKind::OvsSwitch)
            .flat_map(|n| dot1x::port_devices(phys, n))
            .flat_map(|p| p.devs)
            .collect()
    } else {
        HashSet::new()
    };
    for g in &bonds {
        for part in bond::parts(phys, g) {
            let node = part.node;
            let Some((ep, _)) = phys.link(part.primary()).and_then(|l| l.ends_for(node)) else {
                continue;
            };
            let Some(n) = t.node(node) else {
                continue;
            };
            let name = bond::iface_name(phys, node, part.primary());
            let ns = n.netns();
            let members = bond::members(phys, g, node);
            if n.kind == NodeKind::OvsSwitch {
                let lacp = (g.second.is_some() && g.mode == BondMode::Lacp)
                    .then(|| (mlag::system_mac(g), mlag::ovs_key(g), part.links.clone()));
                c.push(cmd_v(ovs_add_bond(
                    &n.name,
                    &name,
                    &members,
                    g.mode,
                    ep,
                    lacp.as_ref(),
                    qinq::applies(n),
                )));
                if let Some(m) = ep.iface.mtu {
                    for (dev, _) in &members {
                        c.push(cmd(&["ip", "link", "set", dev, "mtu", &m.to_string()]));
                    }
                }
            } else {
                let mut a = vec!["ip", "link", "add", "name", &name, "type", "bond", "mode"];
                match g.mode {
                    BondMode::Lacp => a.extend([
                        "802.3ad",
                        "miimon",
                        "100",
                        "lacp_rate",
                        "fast",
                        "xmit_hash_policy",
                        "layer3+4",
                    ]),
                    BondMode::ActiveBackup => a.extend(["active-backup", "miimon", "100"]),
                }
                // Reservkablarna tar emot, så att ändarna inte behöver ha valt
                // samma (se [`crate::bondwatch`]). Mot två switchar skulle
                // det ge dubbla ramar.
                if g.second.is_none() && g.mode == BondMode::ActiveBackup {
                    a.extend(["all_slaves_active", "1"]);
                }
                // De två switcharna uppträder som en mot enheten.
                let (mac, key) = (mlag::system_mac(g), mlag::port_key(g).to_string());
                if g.second.is_some() && g.mode == BondMode::Lacp && node != g.a {
                    a.extend(["ad_actor_system", &mac, "ad_user_port_key", &key]);
                }
                // Med en Open vSwitch i gruppen behöver switcharna veta
                // enhetens adress (se [`crate::mlag`]).
                let host = mlag::host_mac(phys, g).filter(|_| node == g.a);
                if let Some(host) = &host {
                    a.splice(5..5, ["address", host.as_str()]);
                }
                c.push(in_ns(ns, &a));
                for (dev, _) in &members {
                    c.push(in_ns(ns, &["ip", "link", "set", dev, "master", &name]));
                }
                // Båda sidor ska välja samma kabel: Open vSwitch kastar det
                // som kommer på en reservkabel.
                if let (BondMode::ActiveBackup, Some((first, _))) = (g.mode, members.first()) {
                    c.push(in_ns(
                        ns,
                        &["ip", "link", "set", &name, "type", "bond", "primary", first],
                    ));
                }
            }
            for (dev, up) in &members {
                if opts.ovs_userspace
                    && ns.is_some()
                    && phys.nodes.iter().any(|n| n.kind == NodeKind::OvsSwitch)
                {
                    c.push(ign(in_ns(ns, &["ethtool", "-K", dev, "tx", "off"])));
                }
                if *up && !(ns.is_none() && guarded.contains(dev)) {
                    c.push(in_ns(ns, &["ip", "link", "set", dev, "up"]));
                }
            }
        }
    }
    // Bondens gränssnitt ställs in som vilken kabelände som helst, med
    // inställningarna på bondets första kabel. I Open vSwitch finns ingen enhet
    // i kärnan för bondet, bara porten ovan.
    let bond_ifaces: Vec<(NodeId, String, crate::model::Iface)> = bonds
        .iter()
        .flat_map(|g| bond::parts(phys, g))
        .filter(|p| !bond::is_ovs(t, p.node))
        .filter_map(|p| {
            let (ep, _) = phys.link(p.primary())?.ends_for(p.node)?;
            let mut cfg = ep.iface.clone();
            cfg.name = bond::iface_name(phys, p.node, p.primary());
            // Bondet är uppe så länge någon av dess kablar är det.
            cfg.up = p
                .links
                .iter()
                .any(|id| phys.link(*id).is_some_and(|l| l.a.iface.up && l.b.iface.up));
            Some((p.node, cfg.name.clone(), cfg))
        })
        .collect();
    for (node, name, cfg) in &bond_ifaces {
        ifaces.push(KIface {
            ns: t.node(*node).and_then(|n| n.netns()).map(String::from),
            name: name.clone(),
            cfg,
            node: *node,
        });
    }
    steps.extend(step("Länkaggregering", c));

    // I Open vSwitch ligger spärren på portarnas egna gränssnitt, så den läggs
    // när de finns men innan de slås på.
    if sel.dot1x {
        steps.extend(step(
            "802.1X-spärr (Open vSwitch)",
            dot1x_guard(phys, NodeKind::OvsSwitch),
        ));
    }

    // Gränssnitt
    let mut c = Vec::new();
    // Bryggor som redan fått `vlan_filtering 1` (en gång per brygga räcker).
    let mut filtering: Vec<NodeId> = Vec::new();
    for k in &ifaces {
        let ns = k.ns.as_deref();
        let name = k.name.as_str();
        if let Some(m) = k.cfg.mtu {
            c.push(in_ns(ns, &["ip", "link", "set", name, "mtu", &m.to_string()]));
        }
        // En fast MAC-adress bara på datorns eget kort i namnrymden, aldrig på
        // värdens.
        if ns.is_some()
            && t.node(k.node)
                .is_some_and(|n| matches!(n.kind, NodeKind::Pc | NodeKind::Router))
            && let Some(mac) = crate::nac::fixed_mac(&k.cfg.mac)
        {
            c.push(in_ns(ns, &["ip", "link", "set", name, "address", &mac]));
        }
        if let Some(n) = t.node(k.node) {
            match n.kind {
                NodeKind::Switch => {
                    c.push(in_ns(ns, &["ip", "link", "set", name, "master", &n.name]));
                    // En port med VLAN slås på med `vlan_filtering 1`, och
                    // sätts med `bridge vlan` (access: pvid otaggad, trunk:
                    // tillåtna VLAN och ett valfritt otaggat native-VLAN).
                    if vlan_filtering(k.cfg) {
                        if !filtering.contains(&n.id) {
                            filtering.push(n.id);
                            c.push(cmd(&[
                                "ip",
                                "link",
                                "set",
                                &n.name,
                                "type",
                                "bridge",
                                "vlan_filtering",
                                "1",
                            ]));
                        }
                        c.extend(bridge_vlan_cmds(name, &k.cfg.vlan, k.cfg.native_vlan));
                    }
                }
                NodeKind::OvsSwitch => {
                    let mut a = vec![
                        "ovs-vsctl".to_string(),
                        "--may-exist".into(),
                        "add-port".into(),
                        n.name.clone(),
                        name.to_string(),
                    ];
                    match k.cfg.vlan {
                        VlanMode::Access(v) if qinq::applies(n) => a.extend(qinq::ovs_port_args(v)),
                        _ => match voice_args(k.cfg) {
                            Some(voice) => a.extend(voice),
                            None => a.extend(vlan_arg(&k.cfg.vlan)),
                        },
                    }
                    c.push(cmd_v(a));
                }
                NodeKind::Host if k.cfg.bridged => {
                    c.push(in_ns(
                        ns,
                        &["ip", "link", "set", name, "master", n.ns.bridge_name()],
                    ));
                }
                _ => {}
            }
        }
        if t.node(k.node)
            .is_some_and(|n| is_root_host(n) && n.ns.disable_ipv6)
        {
            // Värdens egen dator: bara det här kortet, inte hela datorn.
            c.push(ign(cmd(&[
                "sysctl",
                "-w",
                &format!("net.ipv6.conf.{name}.disable_ipv6=1"),
            ])));
        }
        // Före adresserna: kärnan tömmer IPv6-adresserna när ett gränssnitt
        // läggs under en VRF.
        if let Some(n) = t.node(k.node).filter(|n| n.creates_netns())
            && vrf::defined(n, &k.cfg.vrf)
        {
            c.push(in_ns(ns, &["ip", "link", "set", name, "master", &k.cfg.vrf]));
        }
        // Med DHCP får gränssnittet sin adress av klienten, inte av modellen.
        // DHCP gäller bara IPv4; fasta IPv6-adresser sätts ändå.
        let no_v6 = t
            .node(k.node)
            .is_some_and(|n| n.ns.disable_ipv6 && n.kind.has_netns());
        for a in k.cfg.addrs.iter().filter(|a| !k.cfg.dhcp || is_v6(a)) {
            if let Some(cmd) = addr_add(ns, a, name, no_v6) {
                c.push(cmd);
            }
        }
        // Open vSwitch i användarläge räknar inte om checksummor som kärnan
        // lämnat åt nätverkskortet; då kastar t.ex. dhclient DHCP-svaren.
        // Stäng av avlastningen i labbens namnrymder (ignoreras utan ethtool).
        if opts.ovs_userspace && ns.is_some() && t.nodes.iter().any(|n| n.kind == NodeKind::OvsSwitch) {
            c.push(ign(in_ns(ns, &["ethtool", "-K", name, "tx", "off"])));
        }
        // En spärrad port i Open vSwitch slås på efter sitt flöde.
        if k.cfg.up && !(ns.is_none() && guarded.contains(name)) {
            c.push(in_ns(ns, &["ip", "link", "set", name, "up"]));
        }
        // VLAN-subgränssnitt (router på en pinne).
        if t.node(k.node).is_some_and(|n| n.is_l3()) {
            for sub in &k.cfg.vlans {
                let sn = sub.name(name);
                let vid = sub.vid.to_string();
                c.push(in_ns(
                    ns,
                    &[
                        "ip", "link", "add", "link", name, "name", &sn, "type", "vlan", "id", &vid,
                    ],
                ));
                if let Some(m) = sub.mtu {
                    c.push(in_ns(ns, &["ip", "link", "set", &sn, "mtu", &m.to_string()]));
                }
                if t.node(k.node)
                    .is_some_and(|n| n.creates_netns() && vrf::defined(n, &sub.vrf))
                {
                    c.push(in_ns(ns, &["ip", "link", "set", &sn, "master", &sub.vrf]));
                }
                for a in &sub.addrs {
                    if let Some(cmd) = addr_add(ns, a, &sn, no_v6) {
                        c.push(cmd);
                    }
                }
                if k.cfg.up && !sub.down {
                    c.push(in_ns(ns, &["ip", "link", "set", &sn, "up"]));
                }
            }
        }
    }
    steps.extend(step("Gränssnitt", c));

    // Spärrflödena när portarna finns i bryggan, och sedan slås de nya på.
    if sel.dot1x {
        let mut c = Vec::new();
        for n in t.nodes.iter().filter(|n| n.kind == NodeKind::OvsSwitch) {
            let ports: Vec<String> = dot1x::port_devices(phys, n)
                .into_iter()
                .flat_map(|p| p.devs)
                .collect();
            // Även vid en ändring, så att den lagar en brygga som tappat sina
            // flöden (`ovs-vswitchd` omstartad).
            if opts.ovs_userspace && !ports.is_empty() {
                c.push(cmd(&["ovs-ofctl", "add-flow", &n.name, &dot1x::normal_flow()]));
            }
            for port in &ports {
                c.push(cmd(&["ovs-ofctl", "add-flow", &n.name, &dot1x::drop_flow(port)]));
            }
            for k in ifaces
                .iter()
                .filter(|k| k.node == n.id && k.cfg.up && ports.contains(&k.name))
            {
                c.push(cmd(&["ip", "link", "set", &k.name, "up"]));
            }
            for g in bonds.iter().filter(|g| g.a == n.id || g.b == n.id) {
                for (dev, up) in bond::members(phys, g, n.id) {
                    if up && ports.contains(&dev) {
                        c.push(cmd(&["ip", "link", "set", &dev, "up"]));
                    }
                }
            }
        }
        steps.extend(step("802.1X-flöden", c));
    }

    // Spanning tree på portarna, när de sitter i sina switchar.
    let mut c = Vec::new();
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(n) = t.node(ep.node) else { continue };
            // RSTP på en Linuxbrygga får portarnas värden som argument.
            if !t.is_here(n.id)
                || !n.kind.is_switch()
                || !n.switch.stp
                || rstpd::applies(n)
                || !(sel.link(l.id) || sel.node(n.id))
            {
                continue;
            }
            // Ett VM-gränssnitt eller befintligt kort ställs in på den här änden.
            let Some(p) = t.placement(ep, peer) else { continue };
            for argv in stp::port_argv(
                n.kind,
                n.switch.rstp,
                &p.ifname,
                ep.iface.stp_cost,
                ep.iface.stp_priority,
            ) {
                c.push(cmd_v(argv));
            }
        }
    }
    steps.extend(step("Spanning tree", c));

    // Port security på switchportar. Switchen ligger i värdens namnrymd, så
    // reglerna skrivs dit (inte i en nodnamnrymd). Skriptet skapar nftables-
    // tabellen och tömmer den, och Open vSwitch-flödena börjar med att ta
    // bort Nätlabbs gamla flöden, så att en omstart inte dubblerar dem. När
    // port security stängs av tar nedrivningen bort tabellen respektive
    // flödena.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Switch && (sel.node(n.id) || sel.ps.contains(&n.id)))
    {
        let ports = portsecurity::secured_ports(t, n);
        let script = portsecurity::script(n.id, &ports);
        if !script.is_empty() {
            c.push(cmd(&["nft", &script]));
        }
        for p in ports
            .iter()
            .filter(|p| p.cfg.violation == PortSecurityAction::Shutdown)
        {
            c.push(cmd_v(portsecurity::guard_argv(n.id, n.kind, &n.name, &p.ifname)));
        }
    }
    for n in t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::OvsSwitch && (sel.node(n.id) || sel.ps.contains(&n.id)))
    {
        let ports = portsecurity::secured_ports(t, n);
        for argv in portsecurity::ovs_argv(n, &ports) {
            c.push(cmd_v(argv));
        }
        for p in ports
            .iter()
            .filter(|p| p.cfg.violation == PortSecurityAction::Shutdown)
        {
            c.push(cmd_v(portsecurity::guard_argv(n.id, n.kind, &n.name, &p.ifname)));
        }
    }
    steps.extend(step("Port Security", c));

    // IGMP snooping: bryggan, och sedan portarnas fast leave och fasta grupper.
    let mut c = Vec::new();
    for n in phys
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch() && phys.is_here(n.id))
    {
        if sel.node(n.id) {
            c.extend(mcast::bridge_argv(n).into_iter().map(|a| in_ns_v(n.netns(), a)));
        }
        let ports = mcast::port_argv(phys, n, |p| sel.node(n.id) || p.link.is_some_and(|l| sel.link(l)));
        c.extend(ports.into_iter().map(|a| in_ns_v(n.netns(), a)));
    }
    steps.extend(step("Multicast", c));

    // Snoopingens flöden i Open vSwitch och tjänsten som lär sig bindningarna,
    // innan DHCP-klienterna startar.
    let mut c = Vec::new();
    for n in phys
        .nodes
        .iter()
        .filter(|n| snoop::applies(n) && sel.snoops(n.id))
    {
        if n.kind == NodeKind::OvsSwitch {
            c.extend(snoop::ovs_argv(phys, n).into_iter().map(cmd_v));
        }
        if snoop::guard(n).ipv4 {
            c.push(cmd_v(snoop::start_argv(&snoop::config(phys, n))));
        }
    }
    steps.extend(step(SNOOP_STEP, c));

    // Bond i aktiv/reserv med fler än två kablar mot Open vSwitch.
    let c = bondwatch::watches(phys)
        .iter()
        .filter(|w| sel.link(w.id))
        .map(|w| cmd_v(bondwatch::watch_argv(w)))
        .collect();
    steps.extend(step("Vakt för aktiv/reserv", c));

    // Portarna mellan MLAG-switcharna slutar lära sig adresser, och vakten
    // startar när bonden och bryggorna finns.
    if sel.mlag {
        steps.extend(step("MLAG (två switchar)", mlag_start(phys)));
    }

    // VXLAN
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Host && (sel.node(n.id) || sel.vx.contains(&n.id)))
    {
        for v in &n.ns.vxlans {
            let ns = n.netns();
            c.push(vxlan_add(ns, v));
            if v.bridged {
                c.push(in_ns(
                    ns,
                    &["ip", "link", "set", &v.name, "master", n.ns.bridge_name()],
                ));
            }
            c.push(in_ns(ns, &["ip", "link", "set", &v.name, "up"]));
        }
    }
    // Tunnelportar i switchar (värdens namnrymd).
    for n in t.nodes.iter().filter(|n| n.kind.is_switch() && sel.node(n.id)) {
        for v in &n.switch.vxlans {
            let kernel_dev = n.kind == NodeKind::Switch || opts.ovs_userspace;
            if kernel_dev {
                c.push(vxlan_add(None, v));
            }
            if n.kind == NodeKind::Switch {
                c.push(cmd(&["ip", "link", "set", &v.name, "master", &n.name]));
                c.push(cmd(&["ip", "link", "set", &v.name, "up"]));
                continue;
            }
            let mut a: Vec<String> = ["ovs-vsctl", "--may-exist", "add-port", &n.name, &v.name]
                .map(String::from)
                .to_vec();
            a.extend(vlan_arg(&v.vlan));
            if !kernel_dev {
                a.extend(["--", "set", "interface", &v.name, "type=vxlan"].map(String::from));
                a.push(format!("options:remote_ip={}", v.remote));
                a.push(format!("options:local_ip={}", v.local));
                a.push(format!("options:key={}", v.vni));
                a.push(format!("options:dst_port={}", v.dstport));
            }
            c.push(cmd_v(a));
            if kernel_dev {
                c.push(cmd(&["ip", "link", "set", &v.name, "up"]));
            }
        }
    }
    steps.extend(step("VXLAN", c));

    // EVPN: loopback, en brygga och en VXLAN-enhet per VNI, före FRR.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| sel.node(n.id)) {
        for a in evpn::plan_argv(t, n).into_iter().chain(evpn_gw::plan_argv(t, n)) {
            c.push(in_ns_v(n.netns(), a));
        }
    }
    steps.extend(step("EVPN", c));

    // RSTP-tjänsten när portarna sitter i sin brygga.
    let c = t
        .nodes
        .iter()
        .filter(|n| rstpd::applies(n) && (sel.node(n.id) || sel.rstp.contains(&n.id)))
        .map(|n| cmd_v(rstpd::start_argv(&rstpd::config(t, n))))
        .collect();
    steps.extend(step("Rapid spanning tree", c));

    // LLDP när gränssnitten finns och är uppe.
    let c = t
        .nodes
        .iter()
        .filter(|n| sel.node(n.id) || sel.lldp.contains(&n.id))
        .filter_map(|n| lldp::config(phys, n))
        .map(|c| cmd_v(lldp::start_argv(&c)))
        .collect();
    steps.extend(step("LLDP", c));

    // Kabelegenskaper, när alla portar finns.
    let mut c = Vec::new();
    // En loop utan spanning tree stryps, så att stormen inte tar datorn.
    let loops = stp::unprotected_loops(phys);
    // Gränssnitt med QoS får kabelns egenskaper i sitt eget köträd.
    let qos_ends = qos_ends(phys);
    for l in phys.links.iter().filter(|l| sel.link(l.id) && !opts.no_netem) {
        let Some(n) = stp::effective_netem(phys, &loops, l.id) else {
            continue;
        };
        for p in netem_ends(phys, l) {
            if !qos_ends.iter().any(|q| q.at == p) {
                c.push(in_ns_v(p.ns.as_deref(), netem::replace_argv(&p.ifname, &n)));
            }
        }
    }
    steps.extend(step(NETEM_STEP, c));

    // QoS
    let mut c = Vec::new();
    for q in qos_ends.iter().filter(|q| sel.link(q.link)) {
        let ns = q.at.ns.as_deref();
        c.push(ign(in_ns_v(ns, netem::del_argv(&q.at.ifname))));
        c.extend(
            shaping(phys, &loops, opts, q.link, &q.at)
                .into_iter()
                .map(|a| in_ns_v(ns, a)),
        );
    }
    steps.extend(step(QOS_STEP, c));

    // GRE-tunnlarna efter adresserna på kablarna och före rutterna, som kan
    // gå genom dem. Med IPsec startas en `charon` i namnrymden.
    let mut c = Vec::new();
    let mut modules: Vec<&str> = Vec::new();
    for n in t.nodes.iter().filter(|n| sel.node(n.id)) {
        let dmvpn = dmvpn::plan_argv(t, n);
        let mut tunnels = gre::plan_argv(t, n);
        if tunnels.is_empty() && dmvpn.is_empty() {
            continue;
        }
        let mut need = vec!["ip_gre"];
        if !dmvpn.is_empty() {
            need.extend(["nfnetlink_log", "nft_log"]);
        }
        for m in need {
            if !modules.contains(&m) {
                modules.push(m);
                c.push(ign(cmd(&["modprobe", m])));
            }
        }
        tunnels.extend(dmvpn);
        for a in tunnels {
            c.push(in_ns_v(n.netns(), a));
        }
        if let Some((setup, start)) = gre::ipsec_argv(t, n, ipsec::charon_path()) {
            c.push(cmd_v(setup));
            c.push(in_ns_v(n.netns(), start));
        }
    }
    steps.extend(step("Tunnlar", c));

    // Gästportalens spärr, innan routern börjar vidarebefordra: gästnätet är
    // stängt även om portalen aldrig startar.
    let mut c = Vec::new();
    let lab_dns = dns::lab_server_addr(t);
    for n in t
        .nodes
        .iter()
        .filter(|n| n.creates_netns() && (sel.node(n.id) || sel.portal.contains(&n.id)))
    {
        let script = crate::gastportal::script(n, lab_dns.as_deref());
        if !script.is_empty() {
            c.push(in_ns(Some(&n.name), &["nft", &script]));
        }
        for iface in sel.flush.iter().filter(|f| f.0 == n.id).map(|f| &f.1) {
            let flush = crate::gastportal::flush_script(iface);
            c.push(in_ns(Some(&n.name), &["nft", &flush]));
        }
        if script.is_empty() && sel.portal.contains(&n.id) {
            let delete = crate::gastportal::delete_script();
            c.push(in_ns(Some(&n.name), &["nft", &delete]));
            c.push(ign(cmd(&["rm", "-rf", &crate::gastportal::dir(&n.name)])));
        }
    }
    steps.extend(step("Gästportalens spärr", c));

    // Routing
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.creates_netns() && (sel.node(n.id) || sel.route.contains(&n.id)))
    {
        let ns = Some(n.name.as_str());
        // En orörd nod får bara sina rutter återställda (kärnan släpper dem när
        // kortet försvinner); `replace` tål att en del av dem redan finns.
        let fresh = sel.node(n.id);
        let verb = if fresh { "add" } else { "replace" };
        let mut c2 = Vec::new();
        if fresh {
            // Skrivs alltid ut: en ny namnrymd kan ärva 1 från värden (t.ex. Docker).
            let fwd = if n.ns.forwarding {
                "net.ipv4.ip_forward=1"
            } else {
                "net.ipv4.ip_forward=0"
            };
            c2.push(in_ns(ns, &["sysctl", "-w", fwd]));
            if t.ipv6_on(n.id) {
                // En router som vidarebefordrar IPv6 lyssnar inte på router advertisements.
                let fwd6 = if n.ns.forwarding {
                    "net.ipv6.conf.all.forwarding=1"
                } else {
                    "net.ipv6.conf.all.forwarding=0"
                };
                c2.push(in_ns(ns, &["sysctl", "-w", fwd6]));
            }
        }
        for gw in [n.ns.gateway.trim(), n.ns.gateway6.trim()] {
            if !gw.is_empty() && !(n.ns.disable_ipv6 && is_v6(gw)) {
                c2.push(in_ns(
                    ns,
                    &["ip", "route", verb, "default", "via", gw, "proto", "static"],
                ));
            }
        }
        for r in &n.ns.routes {
            if let Some(a) = static_route(n, r, verb) {
                c2.push(in_ns(ns, &a));
            }
        }
        // Utan ny namnrymd kan gatewayen ligga tillfälligt onåbar: tolerera.
        c.extend(c2.into_iter().map(|x| if fresh { x } else { ign(x) }));
    }
    steps.extend(step("Routing", c));

    // Internetlänkar och regler: egna tabeller, `ip rule`, märkning och NAT,
    // och sist vakten som väljer standardrutten.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| wan::enabled(n) && sel.node(n.id)) {
        let ifaces = vrf::ifaces(t, n);
        let addrs = |i: &str| {
            ifaces
                .iter()
                .find(|x| x.0 == i)
                .map(|x| x.2.clone())
                .unwrap_or_default()
        };
        for a in wan::plan_argv(n, &addrs) {
            c.push(in_ns_v(n.netns(), a));
        }
        if let Some((a, needed)) = wan::policy::nft_argv(n) {
            let cmd = in_ns_v(n.netns(), a);
            // Utan DSCP och kastregler är tabellen bara räknare.
            c.push(if needed { cmd } else { ign(cmd) });
        }
        let watch = wan::watch_argv(n);
        if !watch.is_empty() {
            c.push(in_ns_v(n.netns(), watch));
        }
    }
    steps.extend(step("Internetlänkar och regler", c));

    // SD-WAN när adresserna, rutterna och internetlänkarna finns.
    let mut c = Vec::new();
    if let Some(net) = sdwan::build(t).filter(|_| sel.sdwan)
        && let Some(keys) = sdwan::keys(&net)
    {
        for (i, o) in net.offices.iter().enumerate() {
            let ns = Some(o.name.as_str());
            for a in sdwan::plan_argv(&net, i, &keys, &rstpd::exe()) {
                c.push(in_ns_v(ns, a));
            }
        }
    }
    steps.extend(step("SD-WAN", c));

    // Dynamisk routing efter de statiska rutterna: FRR lär sig resten och rör
    // inte rutterna som planen lagt.
    let mut c = Vec::new();
    let routed: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| frr::enabled(n) && (sel.node(n.id) || sel.frr.contains(&n.id)))
        .collect();
    // MPLS: kärnmodulerna, och loopbacken och kärnans inställningar före FRR.
    if routed.iter().any(|n| crate::mpls::of(n).is_some()) {
        c.extend(crate::mpls::module_argv().into_iter().map(|a| ign(cmd_v(a))));
    }
    for n in routed {
        for a in crate::mpls::plan_argv(t, n) {
            c.push(in_ns_v(n.netns(), a));
        }
        c.push(cmd_v(frr::setup_argv(t, n)));
        c.push(in_ns_v(n.netns(), frr::start_argv(t, n)));
    }
    steps.extend(step("Dynamisk routing", c));

    // SRv6: SID, locator-rutter och inkapsling, direkt i kärnan.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| crate::srv6::of(n).is_some() && (sel.node(n.id) || sel.srv6.contains(&n.id)))
    {
        for a in crate::srv6::plan_argv(t, n) {
            c.push(in_ns_v(n.netns(), a));
        }
    }
    steps.extend(step("SRv6", c));

    // Virtuella gatewayadresser: keepalived lägger dem själv.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| vrrp::enabled(n) && (sel.node(n.id) || sel.vrrp.contains(&n.id)))
    {
        c.push(cmd_v(vrrp::setup_argv(n)));
        c.push(in_ns_v(n.netns(), vrrp::start_argv(&n.name)));
    }
    for n in t
        .nodes
        .iter()
        .filter(|n| hsrp::enabled(n) && (sel.node(n.id) || sel.hsrp.contains(&n.id)))
    {
        c.push(cmd_v(hsrp::setup_argv(n)));
        for a in hsrp::link_argv(n) {
            c.push(in_ns_v(n.netns(), a));
        }
        c.push(in_ns_v(n.netns(), hsrp::start_argv(&n.name)));
    }
    steps.extend(step("Redundant gateway", c));

    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| eigrp::enabled(n) && (sel.node(n.id) || sel.eigrp.contains(&n.id)))
    {
        c.push(cmd_v(eigrp::setup_argv(t, n)));
        c.push(in_ns_v(n.netns(), eigrp::start_argv(&n.name)));
    }
    steps.extend(step("EIGRP", c));

    // Brandvägg och NAT (aldrig på datorn själv)
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns() && sel.node(n.id)) {
        // Nodens egen nft-text, Linux-routerns NAT och brandväggen i `natlabb_fw`.
        // Varje tabell skrivs för sig, så att en ändrad brandvägg inte rör NAT:en.
        let mut scripts = vec![
            crate::nat::script(n),
            crate::firewall::script_with(n, crate::siem::logs_packets(t, n)),
            pppoe::nft_script(n),
            nat64::nft_script(n),
        ];
        // Samma brandvägg för IPv6, i egna tabeller, när noden använder IPv6.
        if t.ipv6_on(n.id) {
            scripts.push(crate::nat::script6(n));
            scripts.push(crate::firewall::script6_with(n, crate::siem::logs_packets(t, n)));
        }
        for rules in scripts {
            if !rules.trim().is_empty() {
                c.push(in_ns(Some(&n.name), &["nft", rules.as_str()]));
            }
        }
    }
    // Orörda brandväggar som börjar eller slutar logga till SIEM.
    for n in t
        .nodes
        .iter()
        .filter(|n| sel.fw.contains(&n.id) && !sel.node(n.id))
    {
        let siem = crate::siem::logs_packets(t, n);
        let mut scripts = vec![crate::firewall::script_with(n, siem)];
        if t.ipv6_on(n.id) {
            scripts.push(crate::firewall::script6_with(n, siem));
        }
        for rules in scripts.iter().filter(|s| !s.is_empty()) {
            c.push(in_ns(Some(&n.name), &["nft", rules.as_str()]));
        }
    }
    steps.extend(step("Brandvägg och NAT", c));

    // Access-listorna i sin egen tabell, och på en orörd nod även NAT-listan.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let changed = sel.acl.contains(&n.id) && !sel.node(n.id);
        if !(sel.node(n.id) || changed) {
            continue;
        }
        let mut script = crate::acl::script(t, n);
        if changed {
            // Båda familjernas tabeller tas bort först, så att en tömd familj inte blir kvar.
            script = crate::acl::delete_script(t.ipv6_on(n.id) || !n.ns.acls6.is_empty()) + &script;
            let nat = crate::nat::table_script(n);
            if !nat.is_empty() {
                c.push(in_ns(Some(&n.name), &["nft", &nat]));
            }
        }
        if !script.is_empty() {
            c.push(in_ns(Some(&n.name), &["nft", &script]));
        }
    }
    steps.extend(step("Access-listor", c));

    // NAT64: efter adresserna, så att poolens och prefixets rutter går att lägga.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| sel.node(n.id)) {
        if let Some(a) = nat64::start_argv(n) {
            c.push(in_ns_v(n.netns(), a));
        }
    }
    steps.extend(step("NAT64", c));

    // Trådlöst: accesspunkterna först, sedan datorerna. Datorer i nät med
    // Enterprise-skydd loggar in först när RADIUS-servern har startats.
    let mut c = Vec::new();
    let mut enterprise_logins = Vec::new();
    for n in t.nodes.iter().filter(|_| sel.wifi) {
        let Some(cfg) = wifi::ap(n) else { continue };
        let ns = Some(n.name.as_str());
        for vid in wifi_enterprise::vlans(t, cfg) {
            let br = cfg.vlan_bridge(vid);
            for l in phys.links_of(n.id).filter(|l| !l.is_radio()) {
                let port = l.ends_for(n.id).and_then(|(me, peer)| phys.placement(me, peer));
                let Some(p) = port else { continue };
                let sub = format!("{}.{vid}", p.ifname);
                let id = vid.to_string();
                c.push(in_ns(
                    ns,
                    &[
                        "ip", "link", "add", "link", &p.ifname, "name", &sub, "type", "vlan", "id", &id,
                    ],
                ));
                c.push(in_ns(ns, &["ip", "link", "set", &sub, "master", &br]));
                c.push(in_ns(ns, &["ip", "link", "set", &sub, "up"]));
            }
        }
        if let Some(r) = wifi_enterprise::config(cfg).filter(|_| wifi_enterprise::needed(cfg)) {
            let address = format!("{}/{}", r.address.0, r.address.1);
            let br = n.ns.bridge_name();
            c.push(in_ns(ns, &["ip", "addr", "add", &address, "dev", br]));
        }
        let user_vlans = wifi_enterprise::user_vlans(t, cfg);
        for net in cfg.nets() {
            if net.security.enterprise() && !user_vlans.is_empty() {
                c.push(cmd_v(wifi::vlan_setup_argv(n, cfg, net.index, &user_vlans)));
            }
        }
        c.push(cmd_v(wifi::ap_setup_argv(n, cfg, !user_vlans.is_empty())));
        c.push(in_ns_v(ns, wifi::ap_start_argv(&n.name)));
    }
    for n in t.nodes.iter().filter(|_| sel.wifi) {
        let Some(cfg) = wifi::ap(n) else { continue };
        for s in wifi::stations(phys, n.id) {
            let roam = wifi_roam::roaming(phys, n.id, &s.login.ssid);
            let enterprise = cfg.net(&s.login.ssid).is_some_and(|x| x.security.enterprise());
            let c = if enterprise {
                &mut enterprise_logins
            } else {
                &mut c
            };
            c.push(cmd_v(wifi::sta_setup_argv(
                &s.node.name,
                cfg,
                s.login,
                roam.as_ref(),
            )));
            let start = if roam.is_some() {
                wifi_roam::start_argv(&s.node.name, s.iface)
            } else {
                wifi::sta_start_argv(&s.node.name, s.iface)
            };
            c.push(in_ns_v(s.node.netns(), start));
        }
    }
    steps.extend(step("Trådlöst nät", c));

    // PPPoE: leverantörerna först, så att de svarar när kunderna ringer upp.
    // En orörd nods tabell för NAT och MSS skrivs om när bara PPPoE ändrats.
    let mut c = Vec::new();
    let wanted = |n: &&Node| pppoe::enabled(n) && (sel.node(n.id) || sel.pppoe.contains(&n.id));
    for n in t
        .nodes
        .iter()
        .filter(wanted)
        .filter(|n| pppoe::server(n).is_some())
    {
        c.push(cmd_v(pppoe::server_setup_argv(n)));
        c.push(in_ns_v(n.netns(), pppoe::server_argv(n)));
    }
    for n in t
        .nodes
        .iter()
        .filter(wanted)
        .filter(|n| pppoe::client(n).is_some())
    {
        if !sel.node(n.id) {
            c.push(in_ns(n.netns(), &["nft", &pppoe::nft_script(n)]));
        }
        c.push(cmd_v(pppoe::client_setup_argv(n)));
        c.push(in_ns_v(n.netns(), pppoe::client_argv(n)));
    }
    steps.extend(step("PPPoE", c));

    // DHCP: servrar och reläer först, sedan klienterna. Allt körs i nodens
    // namnrymd och startas i bakgrunden när adresserna och rutterna finns.
    let mut c = Vec::new();
    let client = dhcp::installed_client().unwrap_or(dhcp::Client::Dhclient);
    // Labbets DNS-server föreslås till klienterna när en server saknar egen DNS-lista.
    let lab_dns = dns::lab_server_addr(t);
    for n in t
        .nodes
        .iter()
        .filter(|n| has_dhcp(t, n) && (sel.node(n.id) || sel.dhcp.contains(&n.id)))
    {
        let ns = Some(n.name.as_str());
        if c.is_empty() {
            c.push(cmd_v(dhcp::setup_argv()));
        }
        // En pool utanför gränssnittets nät (DHCP via relä) får /24 om inget annat sägs.
        let mask_of = |s: &crate::model::DhcpServer| match iface_cidr(t, n, &s.iface)
            .and_then(|a| dhcp::split_cidr(&a).map(|(_, p)| (a, p)))
        {
            Some((a, p)) if dhcp::ip_in_subnet(&s.pool_start, &a) => Some(dhcp::netmask(p)),
            _ => Some("255.255.255.0".to_string()),
        };
        // Nätverksstartens filer läggs i TFTP-roten innan dnsmasq startar.
        for (i, s) in n.ns.dhcp_servers.iter().enumerate() {
            if let Some(a) = pxe::setup_argv(n, i, s) {
                c.push(cmd_v(a));
            }
        }
        if let Some(a) = dhcp::server_argv_with(n, &mask_of, lab_dns.as_deref()) {
            c.push(in_ns_v(ns, a));
        }
        let addr_of =
            |i: &str| iface_cidr(t, n, i).and_then(|a| dhcp::split_cidr(&a).map(|(ip, _)| ip.to_string()));
        if let Some(a) = dhcp::relay_argv_with(n, &addr_of) {
            c.push(in_ns_v(ns, a));
        }
        for i in dhcp_client_ifaces(t, n) {
            // `dhclient` sätter inget själv: hjälpslingan startas först.
            if client == dhcp::Client::Dhclient {
                c.push(in_ns_v(ns, dhclient::apply_argv(&n.name, &i, false)));
            }
            c.push(in_ns_v(ns, dhcp::client_argv(client, &n.name, &i)));
        }
        if t.ipv6_on(n.id)
            && let Some(a) = dhcp::ra_argv_with(n, &|i| iface_cidr6(t, n, i))
        {
            c.push(in_ns_v(ns, a));
        }
        for (i, mode) in auto6_ifaces(t, n) {
            let autoconf = mode == Auto6::Slaac;
            c.push(in_ns_v(ns, dhcp::accept_ra_argv(&i, autoconf, n.ns.forwarding)));
            if mode == Auto6::Dhcp6 {
                c.push(in_ns_v(ns, dhclient::apply_argv(&n.name, &i, true)));
                c.push(in_ns_v(ns, dhclient::client_argv(&n.name, &i, true)));
            }
        }
    }
    steps.extend(step("DHCP", c));

    // Prefixdelegering: leverantörerna först, sedan kunderna som frågar dem.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| sel.node(n.id) || sel.pd.contains(&n.id))
    {
        if let Some(s) = pd::server_of(n)
            && can_run(pd::server_installed())
            && let Some(subnet) = pd::address6(t, n, &s.iface)
            && let Some(a) = pd::server_argv(&n.name, s, subnet)
        {
            c.push(in_ns_v(Some(&n.name), a));
        }
    }
    for n in t.nodes.iter() {
        let Some(p) = pd::client_of(n) else { continue };
        let full = sel.node(n.id) || sel.pd.contains(&n.id);
        if !full && !sel.pdkick.contains(&n.id) {
            continue;
        }
        let ns = Some(n.name.as_str());
        if full {
            c.push(in_ns_v(ns, dhcp::accept_ra_argv(&p.iface, true, n.ns.forwarding)));
            c.push(in_ns_v(ns, pd::client_argv(&n.name, p)));
        }
        c.push(in_ns_v(ns, pd::dhclient_argv(&n.name, p)));
        if full {
            c.push(in_ns_v(ns, pd::ra_argv(&n.name, p)));
        }
    }
    steps.extend(step(PD_STEP, c));

    // Tjänster: först skrivs konfigurationen och startsidan, sedan startas
    // programmen i nodens namnrymd. Det sker efter adresserna och rutterna, så
    // att startsidan kan visa nodens IP.
    //
    // VPN-gatewayns nycklar skapas en gång för hela planen, så att båda
    // sidorna av en tunnel får varandras publika nycklar. Saknas
    // wireguard-tools blir listan tom och ingen tunnel byggs (validate varnar).
    let gws = if t.nodes.iter().any(|n| {
        has_services(n)
            && (sel.node(n.id) || sel.svc.contains(&n.id))
            && n.ns.services.iter().any(vpn::is_wireguard)
    }) {
        match &opts.keys {
            Some(k) => k.wireguard.clone(),
            None => vpn::gateways(t),
        }
    } else {
        Vec::new()
    };
    // OpenVPN delar en nyckel mellan båda sidorna av tunneln, så den skapas en
    // gång per bygge. Går `/dev/urandom` inte att läsa blir det ingen tunnel;
    // `validate` varnar redan när `openvpn` saknas.
    let ovpn_key = if t.nodes.iter().any(|n| {
        has_services(n)
            && (sel.node(n.id) || sel.svc.contains(&n.id))
            && n.ns.services.iter().any(vpn::is_openvpn)
    }) {
        match &opts.keys {
            Some(k) => k.openvpn.clone(),
            None => vpn::new_static_key(),
        }
    } else {
        None
    };
    // IPsec delar en förhandsdelad nyckel mellan två gateways, så nycklarna
    // skapas en gång per bygge. `validate` varnar när strongSwan saknas.
    let ipsec_keys = if t.nodes.iter().any(|n| {
        has_services(n)
            && (sel.node(n.id) || sel.svc.contains(&n.id))
            && n.ns.services.iter().any(ipsec::is_ipsec)
    }) {
        match &opts.keys {
            Some(k) => k.ipsec.clone(),
            None => ipsec::pair_keys(t),
        }
    } else {
        Vec::new()
    };
    let mut c = Vec::new();
    // IPsec med certifikat: labbets CA och alla gatewayers certifikat skapas i
    // ett svep, innan gatewayerna startas.
    // Med HTTPS i ritningen skapas också webbservrarnas certifikat, och
    // datorerna får lita på CA:n (se `webcert`).
    let cert_wanted = |id: NodeId| sel.node(id) || sel.svc.contains(&id);
    let pki = webcert::pki_argv(t, &cert_wanted, &|id| {
        ipsec::charon_path().is_some() && t.node(id).is_some_and(has_services) && cert_wanted(id)
    });
    if !pki.is_empty() {
        c.push(cmd_v(pki));
    }
    let trust = webcert::trust_argv(t, &cert_wanted);
    if !trust.is_empty() {
        c.push(cmd_v(trust));
    }
    // IPsec-gatewayerna startas sist, den med högst id först: den med lägst id
    // kopplar upp sig när den startar, och svarar den andra sidan innan den har
    // läst in sin anslutning nekas förhandlingen.
    let mut ipsec_starts: Vec<(NodeId, Cmd, Cmd)> = Vec::new();
    // DNSSEC: alla signerade zoner och resolvrarnas ankare skapas i ett svep,
    // efter att filerna skrivits och före att servrarna startar.
    let dnssec_argv = dnssec::argv(t, &|id| {
        t.node(id).is_some_and(has_services) && (sel.node(id) || sel.svc.contains(&id))
    });
    let mut dnssec_starts: Vec<Cmd> = Vec::new();
    // Domänkontrollanterna startas först: filservrarna i domänen går med när
    // de andra tjänsterna är igång.
    let mut member_starts: Vec<Cmd> = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| has_services(n) && (sel.node(n.id) || sel.svc.contains(&n.id)))
    {
        for i in 0..n.ns.services.len() {
            if ad::is_ad(&n.ns.services[i]) && can_run(ad::installed()) {
                c.push(cmd_v(ad::setup_argv(t, n, i, &opts.data_lab)));
                c.push(in_ns_v(n.netns(), ad::start_argv(n, i)));
            }
        }
    }
    // Prometheus mål och regler skrivs före starten; en server som redan kör
    // läser om dem.
    for (id, index) in matvarden::servers(t) {
        let listed = sel.node(id) || sel.svc.contains(&id) || sel.metrics_files.contains(&id);
        if let Some(n) = t.node(id).filter(|_| listed && t.is_here(id)) {
            c.push(cmd_v(matvarden::files_argv(t, n, index)));
        }
    }
    for n in t
        .nodes
        .iter()
        .filter(|n| has_services(n) && (sel.node(n.id) || sel.svc.contains(&n.id)))
    {
        let addr = services::node_addr(t, n).unwrap_or_default();
        for i in 0..n.ns.services.len() {
            // VPN-gatewayn skriver konfigurationen med det fasta skriptet och
            // startar tunneln med `wg-quick`; `wg-quick` sätter adressen och
            // lägger till rutterna för `vpn_networks`.
            if vpn::is_wireguard(&n.ns.services[i]) {
                let setup = vpn::setup_argv(t, n, i, &gws);
                if setup.is_empty() {
                    continue;
                }
                c.push(cmd_v(setup));
                c.push(in_ns_v(n.netns(), vpn::start_argv(n, i)));
                continue;
            }
            // OpenVPN skriver den delade nyckeln och konfigurationen och
            // startar programmet med ett fast skript i nodens namnrymd.
            if vpn::is_openvpn(&n.ns.services[i]) {
                let Some(key) = ovpn_key.as_deref() else {
                    continue;
                };
                let setup = vpn::openvpn_setup_argv(t, n, i, key);
                if !setup.is_empty() {
                    c.push(cmd_v(setup));
                    c.push(in_ns_v(n.netns(), vpn::openvpn_start_argv(n, i)));
                }
                continue;
            }
            // IPsec skriver strongSwans och swanctl:s konfiguration och startar
            // charon med ett fast skript i nodens namnrymd. Utan strongSwan,
            // adresser eller nyckel blir det inget kommando (validate varnar).
            if ipsec::is_ipsec(&n.ns.services[i]) {
                let setup = ipsec::setup_argv(t, n, i, &ipsec_keys);
                let start = ipsec::start_argv(n, i);
                if !setup.is_empty() && !start.is_empty() {
                    ipsec_starts.push((n.id, cmd_v(setup), in_ns_v(n.netns(), start)));
                }
                continue;
            }
            // E-postservern behöver ritningen: de andra domänerna och adresserna.
            if mail::is_mail(&n.ns.services[i]) {
                if services::installed(n.ns.services[i].engine) {
                    c.push(cmd_v(mail::setup_argv(t, n, i, &opts.data_lab)));
                    c.push(in_ns_v(n.netns(), mail::start_argv(n, i)));
                }
                continue;
            }
            // Katalogservern hoppas över när slapd saknas (validate varnar).
            if ldap::is_ldap(&n.ns.services[i]) && !ldap::installed() {
                continue;
            }
            // RADIUS-servern behöver ritningen: switcharna som får fråga.
            if radius::is_radius(&n.ns.services[i]) {
                if radius::installed() {
                    c.push(cmd_v(radius::setup_argv(t, n, i)));
                    c.push(in_ns_v(n.netns(), radius::start_argv(n, i)));
                }
                continue;
            }
            // Telefonväxeln behöver ritningen: telefonernas nummer.
            if n.ns.services[i].kind == crate::model::ServiceKind::Pbx {
                if can_run(voip::pbx::installed()) {
                    c.push(cmd_v(voip::pbx::setup_argv(t, n, i)));
                    c.push(in_ns_v(n.netns(), voip::pbx::start_argv(n, i)));
                }
                continue;
            }
            // MQTT-mäklaren behöver ritningen: användarna och reglerna.
            if n.ns.services[i].kind == crate::model::ServiceKind::Mqtt {
                if can_run(crate::iot::broker::installed()) {
                    c.push(cmd_v(crate::iot::broker::setup_argv(t, n, i)));
                    c.push(in_ns_v(n.netns(), crate::iot::broker::start_argv(n, i)));
                }
                continue;
            }
            // Domänkontrollanterna är redan startade.
            if ad::is_ad(&n.ns.services[i]) {
                continue;
            }
            // En filserver i en domän går med i den och startar sist. Utan
            // domänkontrollant blir det inget kommando (validate varnar).
            if ad::is_member(&n.ns.services[i]) {
                if let Some(dom) = ad::find(t, &n.ns.services[i].ad_realm)
                    && can_run(ad::member_installed())
                {
                    member_starts.push(cmd_v(fileserver::member_setup_argv(n, i, &opts.data_lab, &dom)));
                    member_starts.push(cmd_v(ad::member_setup_argv(n, i, &dom)));
                    member_starts.push(in_ns_v(n.netns(), ad::member_start_argv(n, i)));
                }
                continue;
            }
            // Filservern hoppas över när programmet saknas (validate varnar).
            if fileserver::is_files(&n.ns.services[i]) {
                if fileserver::installed(n.ns.services[i].engine) {
                    c.push(cmd_v(fileserver::setup_argv(n, i, &opts.data_lab)));
                    c.push(in_ns_v(n.netns(), fileserver::start_argv(n, i)));
                }
                continue;
            }
            // Åtkomstgatewayen behöver ritningen: användarna och backenderna.
            if zerotrust::is_gateway(&n.ns.services[i]) {
                if can_run(services::installed(n.ns.services[i].engine)) {
                    c.push(cmd_v(zerotrust::setup_argv(t, n, i)));
                    c.push(in_ns_v(n.netns(), zerotrust::start_argv(n, i)));
                }
                continue;
            }
            // Webbrandväggen behöver ritningen, och ett eget program för loggen.
            if crate::waf::is_waf(&n.ns.services[i]) {
                if can_run(crate::waf::installed()) {
                    c.push(cmd_v(crate::waf::setup_argv(t, n, i)));
                    c.push(in_ns_v(n.netns(), crate::waf::start_argv(n, i)));
                    c.push(in_ns_v(n.netns(), crate::waf::log_argv(n, i)));
                }
                continue;
            }
            // PostgreSQL ger inget kommando när programmet saknas (validate varnar).
            let setup = services::setup_argv(n, i, &addr);
            if !setup.is_empty() {
                c.push(cmd_v(setup));
            }
            let start = services::start_argv(n, i);
            if !start.is_empty() {
                let s = &n.ns.services[i];
                if dnssec::signs(s) || dnssec::validates(s) {
                    dnssec_starts.push(in_ns_v(n.netns(), start));
                } else {
                    c.push(in_ns_v(n.netns(), start));
                }
            }
            // IPS-läget: kö-regeln läggs när motorn är igång, så att inga
            // paket skickas till en kö som ingen lyssnar på.
            if ids::is_inline(&n.ns.services[i]) {
                c.push(in_ns_v(n.netns(), ids::queue_argv(n, i, true)));
            }
        }
    }
    if !dnssec_argv.is_empty() {
        c.push(cmd_v(dnssec_argv));
    }
    c.append(&mut dnssec_starts);
    c.append(&mut member_starts);
    ipsec_starts.sort_by_key(|x| std::cmp::Reverse(x.0));
    c.extend(
        ipsec_starts
            .into_iter()
            .flat_map(|(_, setup, start)| [setup, start]),
    );
    steps.extend(step("Tjänster", c));
    steps.extend(step("Trådlöst: inloggning", enterprise_logins));

    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| {
        crate::gastportal::enabled(n)
            && (sel.node(n.id) || sel.portal.contains(&n.id) || sel.svc.contains(&n.id))
    }) {
        c.push(cmd_v(crate::gastportal::setup_argv(n)));
        c.push(in_ns_v(n.netns(), crate::gastportal::start_argv(n)));
    }
    steps.extend(step("Gästportal", c));

    // IP-telefonerna efter växeln, så att registreringen går igenom direkt.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| {
        n.ns.phone.is_some() && n.netns().is_some() && (sel.node(n.id) || sel.svc.contains(&n.id))
    }) {
        if let Some(bridge) = voip::phone::bridge_argv(t, n) {
            c.push(in_ns_v(n.netns(), bridge));
        }
        if can_run(voip::phone::installed()) && voip::phone::ready(t, n) {
            c.push(cmd_v(voip::phone::setup_argv(t, n)));
            c.push(cmd_v(voip::phone::sound_argv(n)));
            c.push(in_ns_v(n.netns(), voip::phone::start_argv(n)));
        }
    }
    steps.extend(step("IP-telefoner", c));
    // Bara gatewayen får nå skyddade backends (se `zerotrust`).
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.netns().is_some()) {
        let wanted = sel.node(n.id) && !zerotrust::protection(t, n.id).is_empty();
        if wanted || sel.zt_protect.contains(&n.id) {
            c.push(in_ns_v(n.netns(), zerotrust::protect_argv(t, n.id)));
        }
    }
    steps.extend(step("Skydd bakom gatewayen", c));

    // Datorer som frågar över DoT eller DoH får en egen vidarebefordrare.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.netns().is_some()) {
        if (sel.node(n.id) || sel.dns_fwd.contains(&n.id))
            && can_run(crate::kryptdns::installed())
            && let Some(a) = crate::kryptdns::start_argv(t, n)
        {
            c.push(in_ns_v(n.netns(), a));
        }
    }
    steps.extend(step("Krypterad DNS", c));

    // Routerns spärr och omstyrning av DNS.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.netns().is_some()) {
        let wanted = sel.node(n.id) && crate::kryptdns::policy_script(t, n).is_some();
        if wanted || sel.dns_policy.contains(&n.id) {
            c.push(in_ns_v(n.netns(), crate::kryptdns::policy_argv(t, n)));
        }
    }
    steps.extend(step("DNS-regler", c));

    // En ändrad policy läses om utan att gatewayen startas om.
    let mut c = Vec::new();
    for (n, i) in zerotrust::gateways(t) {
        if sel.zt_policy.contains(&n.id) && can_run(services::installed(n.ns.services[i].engine)) {
            c.push(cmd_v(zerotrust::setup_argv(t, n, i)));
            c.push(cmd_v(zerotrust::reload_argv(n, i)));
        }
    }
    steps.extend(step("Åtkomstpolicy", c));

    // IoT-enheterna efter mäklaren, så att de ansluter direkt.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.ns.iot.is_some() && n.netns().is_some() && (sel.node(n.id) || sel.svc.contains(&n.id)))
    {
        if crate::iot::device::config(t, n).is_some() {
            c.push(cmd_v(crate::iot::device::setup_argv(t, n)));
            c.push(in_ns_v(n.netns(), crate::iot::device::start_argv(n)));
        }
    }
    steps.extend(step("IoT-enheter", c));

    // Styrenheterna före filtret och panelerna, så att de svarar direkt.
    let mut c = Vec::new();
    for role in [
        crate::modbus::device::Role::Plc,
        crate::modbus::device::Role::Filter,
        crate::modbus::device::Role::Hmi,
    ] {
        for n in t.nodes.iter().filter(|n| {
            crate::modbus::device::roles(n).contains(&role)
                && n.netns().is_some()
                && (sel.node(n.id) || sel.svc.contains(&n.id))
        }) {
            let setup = crate::modbus::device::setup_argv(t, n, role);
            if !setup.is_empty() {
                c.push(cmd_v(setup));
                c.push(in_ns_v(n.netns(), crate::modbus::device::start_argv(n, role)));
            }
        }
    }
    steps.extend(step("Styrnät", c));

    // 802.1X efter tjänsterna, så att RADIUS-servern svarar när datorerna
    // loggar in. Portarna spärrades redan efter port security.
    if sel.dot1x {
        let (switches, clients) = dot1x_up(phys, opts);
        steps.extend(step("802.1X på switchar", switches));
        steps.extend(step("802.1X-inloggning", clients));
    }

    // Portspeglingen efter 802.1X, som använder samma `clsact`-kö på porten.
    steps.extend(step("Portspegling", span_up(phys, sel)));

    // Klientinställningarna sist, när alla servrar är igång.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| has_services(n) && (sel.node(n.id) || sel.svc.contains(&n.id)))
    {
        if ntp::has_client(n) {
            c.push(cmd_v(ntp::client_setup_argv(n)));
            c.push(in_ns_v(n.netns(), ntp::client_start_argv(n)));
        }
    }
    steps.extend(step("Tidssynk", c));
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| has_services(n) && (sel.node(n.id) || sel.svc.contains(&n.id)))
    {
        let setup = syslog::client_setup_argv(n);
        if !setup.is_empty() {
            c.push(cmd_v(setup));
            c.push(in_ns_v(n.netns(), syslog::client_start_argv(n)));
        }
    }
    steps.extend(step("Loggsändare", c));
    let mut c = Vec::new();
    for s in crate::siem::setups(t) {
        if sel.node(s.node) || sel.siem.contains(&s.node) {
            match &s.netns {
                Some(ns) => c.push(in_ns_v(Some(ns), s.start)),
                None => c.push(cmd_v(s.start)),
            }
        }
    }
    steps.extend(step("Loggkällor till SIEM", c));
    steps.extend(step("Flödesexport", flow_up(t, sel)));
    let c = crate::ssh::setups(t, opts.tap_owner_uid)
        .into_iter()
        .filter(|s| sel.node(s.node) || sel.ssh.contains(&s.node))
        .map(|s| in_ns_v(Some(&s.name), s.start))
        .collect();
    steps.extend(step("SSH-relä", c));
    let c = crate::ssh::aaa_setups(t, opts.tap_owner_uid)
        .into_iter()
        .filter(|s| sel.node(s.node) || sel.aaa.contains(&s.node))
        .map(|s| in_ns_v(Some(&s.name), s.start))
        .collect();
    steps.extend(step("Relä till AAA-servrar", c));
    let mut c = Vec::new();
    for s in matvarden::setups(t) {
        if sel.node(s.node) || sel.metrics.contains(&s.node) {
            c.push(cmd_v(s.setup));
            c.push(in_ns_v(Some(&s.name), s.start));
        }
    }
    steps.extend(step("Mätvärden", c));
    steps.extend(step("Kubernetes-appar", k8s_apps(t, sel)));

    Plan {
        steps,
        restore: Vec::new(),
    }
}

/// Flödesexportörerna, och sFlow på Open vSwitch (se `crate::flode`). Efter
/// tjänsterna, så att insamlaren redan lyssnar.
fn flow_up(t: &Topology, sel: &Sel) -> Vec<Cmd> {
    let mut c = Vec::new();
    for s in crate::flode::setups(t) {
        if !(sel.node(s.node) || sel.flow.contains(&s.node)) {
            continue;
        }
        match &s.netns {
            Some(ns) => c.push(in_ns_v(Some(ns), s.start)),
            None => c.push(cmd_v(s.start)),
        }
        c.extend(s.ovs.map(cmd_v));
    }
    c
}

/// Speglingen på de switchar `sel` pekar ut, och lyssnarportarna bakom den.
/// Kubernetes-noderna: avbilderna hämtas och sparas, och noderna startas.
fn k8s_up(t: &Topology, opts: &PlanOptions, sel: &Sel) -> Vec<Cmd> {
    let mut c = Vec::new();
    for name in k8s::cluster_names(t) {
        let nodes: Vec<&Node> = k8s::members(t, &name).filter(|n| sel.node(n.id)).collect();
        let Some(first) = nodes.first() else { continue };
        let cluster = k8s::cluster(t, &name);
        let Some(version) = cluster.version() else {
            continue;
        };
        let engine = first.container.engine;
        let images = k8s::cluster_images(&cluster);
        for image in std::iter::once(version.k3s).chain(images.iter().map(String::as_str)) {
            c.push(cmd_v(container::pull_argv(engine, image)));
        }
        c.push(cmd_v(k8s::images_argv(
            engine,
            &name,
            k8s::need_mb(t, &name),
            &images,
        )));
        for n in nodes {
            if let Some(spec) = k8s::run_spec(t, n, opts.mark.as_deref()) {
                c.push(cmd_v(k8s::fresh_argv(&spec.name)));
                c.push(cmd_v(spec.argv()));
            }
        }
    }
    c
}

/// Klustrens appar. Vid en ändring läses nya avbilder in i de noder som redan
/// kör, och manifestet skrivs om.
fn k8s_apps(t: &Topology, sel: &Sel) -> Vec<Cmd> {
    let mut c = Vec::new();
    for name in k8s::cluster_names(t) {
        let Some(server) = k8s::server(t, &name) else {
            continue;
        };
        let changed = sel.apps.contains(&name);
        if !sel.node(server.id) && !changed {
            continue;
        }
        let cluster = k8s::cluster(t, &name);
        let engine = server.container.engine;
        let kept: Vec<&Node> = k8s::members(t, &name)
            .filter(|n| !sel.node(n.id) && t.is_here(n.id))
            .collect();
        if changed && !kept.is_empty() {
            let images = k8s::cluster_images(&cluster);
            for image in &images {
                c.push(cmd_v(container::pull_argv(engine, image)));
            }
            c.push(cmd_v(k8s::images_argv(engine, &name, 0, &images)));
            c.extend(
                kept.iter()
                    .map(|n| cmd_v(k8s::import_argv(engine, n.container_name()))),
            );
        }
        c.push(cmd_v(k8s::apply_argv(
            engine,
            server.container_name(),
            k8s::members(t, &name).count(),
            &k8s::manifest(&cluster),
            cluster.has_extras() || sel.apps_prune.contains(&name),
        )));
    }
    c
}

fn span_up(t: &Topology, sel: &Sel) -> Vec<Cmd> {
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| sel.mirrors(n.id)) {
        for (argv, ignore) in span::up(t, n) {
            let x = cmd_v(argv);
            c.push(if ignore { ign(x) } else { x });
        }
        for (id, iface) in span::taps(t, n) {
            let ns = t.node(id).and_then(|n| n.netns());
            for (argv, ignore) in span::tap_commands(&iface, t.ipv6_on(id), true) {
                let x = in_ns_v(ns, argv);
                c.push(if ignore { ign(x) } else { x });
            }
        }
    }
    c
}

/// Tar bort speglingen. Lyssnarportarna på noder som ligger kvar ställs
/// tillbaka.
fn span_down(t: &Topology, sel: &Sel) -> Vec<Cmd> {
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| sel.mirrors(n.id)) {
        let shared: Vec<String> = dot1x::port_devices(t, n)
            .into_iter()
            .flat_map(|p| p.devs)
            .collect();
        for (argv, _) in span::down(t, n, &shared) {
            c.push(ign(cmd_v(argv)));
        }
        for (id, iface) in span::taps(t, n).into_iter().filter(|x| !sel.node(x.0)) {
            let ns = t.node(id).and_then(|n| n.netns());
            for (argv, _) in span::tap_commands(&iface, t.ipv6_on(id), false) {
                c.push(ign(in_ns_v(ns, argv)));
            }
        }
    }
    c
}

/// Regelverken som spärrar 802.1X-portarna i switchar av slaget `kind`.
fn dot1x_guard(t: &Topology, kind: NodeKind) -> Vec<Cmd> {
    t.nodes
        .iter()
        .filter(|n| n.kind == kind)
        .filter_map(|n| {
            let ports = dot1x::port_devices(t, n);
            let script = dot1x::script_with(kind, n.id, &ports, crate::nac::applies(t, n));
            (!script.is_empty()).then(|| cmd(&["nft", &script]))
        })
        .collect()
}

/// Managementnamnrymden, veth-paren och `hostapd` för varje switch med 802.1X,
/// och `wpa_supplicant` för varje inloggning.
fn dot1x_up(t: &Topology, opts: &PlanOptions) -> (Vec<Cmd>, Vec<Cmd>) {
    let (mut c, mut clients) = (Vec::new(), Vec::new());
    if !dot1x::installed() {
        return (c, clients);
    }
    for n in &t.nodes {
        let ports = dot1x::port_devices(t, n);
        let Some(cfg) = dot1x::config(n).filter(|_| !ports.is_empty()) else {
            continue;
        };
        let ns = dot1x::ns_name(n.id);
        let ns = ns.as_str();
        c.push(cmd(&["ip", "netns", "add", ns]));
        c.push(in_ns(Some(ns), &["ip", "link", "set", "lo", "up"]));
        c.push(ign(in_ns(
            Some(ns),
            &[
                "sysctl",
                "-w",
                "net.ipv6.conf.all.disable_ipv6=1",
                "net.ipv6.conf.default.disable_ipv6=1",
            ],
        )));
        let mgmt = dot1x::mgmt_link(n.id);
        c.push(cmd(&[
            "ip", "link", "add", "name", &mgmt, "type", "veth", "peer", "name", "mgmt0", "netns", ns,
        ]));
        if n.kind == NodeKind::OvsSwitch {
            // En accessport: utan VLAN bara otaggade ramar, aldrig en trunk.
            let vlan = match cfg.vlan {
                Some(v) => format!("tag={v}"),
                None => "vlan_mode=access".to_string(),
            };
            c.push(cmd(&[
                "ovs-vsctl",
                "--may-exist",
                "add-port",
                &n.name,
                &mgmt,
                &vlan,
            ]));
            if opts.ovs_userspace {
                c.push(ign(in_ns(Some(ns), &["ethtool", "-K", "mgmt0", "tx", "off"])));
            }
        } else {
            c.push(cmd(&["ip", "link", "set", &mgmt, "master", &n.name]));
            if let Some(v) = cfg.vlan {
                let v = v.to_string();
                c.push(cmd(&[
                    "bridge", "vlan", "add", "dev", &mgmt, "vid", &v, "pvid", "untagged",
                ]));
            }
        }
        c.push(cmd(&["ip", "link", "set", &mgmt, "up"]));
        let addr = format!("{}/{}", cfg.address.0, cfg.address.1);
        c.push(in_ns(Some(ns), &["ip", "addr", "add", &addr, "dev", "mgmt0"]));
        c.push(in_ns(Some(ns), &["ip", "link", "set", "mgmt0", "up"]));
        for (i, port) in ports.iter().enumerate() {
            let (root, inner) = (dot1x::eap_link(n.id, i), format!("eap{i}"));
            c.push(cmd(&[
                "ip", "link", "add", "name", &root, "type", "veth", "peer", "name", &inner, "netns", ns,
            ]));
            // Ingen egen IPv6-adress på änden i datorns namnrymd.
            c.push(ign(cmd(&["ip", "link", "set", &root, "addrgenmode", "none"])));
            c.push(cmd(&["ip", "link", "set", &root, "up"]));
            c.push(in_ns(Some(ns), &["ip", "link", "set", &inner, "up"]));
            for dev in port.devs.iter().chain([&root]) {
                c.push(cmd(&["tc", "qdisc", "add", "dev", dev, "clsact"]));
            }
            // EAPOL från varje enhet till paret, och från paret ut på alla.
            const EAPOL: [&str; 4] = ["ingress", "protocol", "0x888e", "matchall"];
            for dev in &port.devs {
                let mut a = vec!["tc", "filter", "add", "dev", dev.as_str()];
                a.extend(EAPOL);
                a.extend(["action", "mirred", "egress", "redirect", "dev", &root]);
                c.push(cmd(&a));
            }
            let mut a = vec!["tc", "filter", "add", "dev", root.as_str()];
            a.extend(EAPOL);
            for (j, dev) in port.devs.iter().enumerate() {
                let how = if j + 1 == port.devs.len() {
                    "redirect"
                } else {
                    "mirror"
                };
                a.extend(["action", "mirred", "egress", how, "dev", dev]);
            }
            c.push(cmd(&a));
        }
        c.push(cmd_v(dot1x::switch_setup_argv(t, n, &cfg, &ports)));
        c.push(in_ns_v(Some(ns), dot1x::hostapd_argv(n.id)));
        if crate::nac::applies(t, n) {
            // Användarens VLAN kräver att bryggan filtrerar på VLAN.
            if n.kind == NodeKind::Switch {
                c.push(cmd(&[
                    "ip",
                    "link",
                    "set",
                    &n.name,
                    "type",
                    "bridge",
                    "vlan_filtering",
                    "1",
                ]));
            }
            c.push(cmd_v(crate::nac::start_argv(t, n)));
        } else {
            c.push(cmd_v(dot1x::watch_argv(n.id)));
        }
    }
    for n in &t.nodes {
        for (iface, login) in dot1x::logins(t, n) {
            clients.push(cmd_v(dot1x::client_setup_argv(n, &iface, login)));
            clients.push(in_ns_v(n.netns(), dot1x::client_start_argv(n.id, &iface)));
        }
    }
    (c, clients)
}

/// Utloggning och nedrivning av 802.1X. Körs före tjänsterna och kablarna.
fn dot1x_down(t: &Topology) -> Vec<Cmd> {
    let mut c = Vec::new();
    let mut any = false;
    for n in &t.nodes {
        for (iface, _) in dot1x::logins(t, n) {
            any = true;
            c.push(ign(in_ns_v(n.netns(), dot1x::client_stop_argv(n.id, &iface))));
            c.push(ign(cmd(&["rm", "-rf", &dot1x::client_dir(n.id)])));
        }
    }
    for n in &t.nodes {
        let ports = dot1x::port_devices(t, n);
        if ports.is_empty() {
            continue;
        }
        any = true;
        if dot1x::config(n).is_some() {
            c.push(ign(cmd_v(dot1x::stop_argv(n.id))));
            for (i, port) in ports.iter().enumerate() {
                for dev in &port.devs {
                    c.push(ign(cmd(&["tc", "qdisc", "del", "dev", dev, "clsact"])));
                }
                c.push(ign(cmd(&["ip", "link", "del", &dot1x::eap_link(n.id, i)])));
            }
            if n.kind == NodeKind::OvsSwitch {
                c.push(ign(cmd(&[
                    "ovs-vsctl",
                    "--if-exists",
                    "del-port",
                    &n.name,
                    &dot1x::mgmt_link(n.id),
                ])));
            }
            c.push(ign(cmd(&["ip", "link", "del", &dot1x::mgmt_link(n.id)])));
            c.push(ign(cmd(&["ip", "netns", "del", &dot1x::ns_name(n.id)])));
        }
        if n.kind == NodeKind::OvsSwitch {
            for port in ports.iter().flat_map(|p| &p.devs) {
                c.push(ign(cmd(&[
                    "ovs-ofctl",
                    "del-flows",
                    &n.name,
                    &dot1x::drop_flow_filter(port),
                ])));
            }
        }
        c.push(ign(cmd(&[
            "nft",
            &format!("delete table {}", dot1x::table_spec(n)),
        ])));
        c.push(ign(cmd(&["rm", "-rf", &dot1x::switch_dir(n.id)])));
    }
    if any {
        c.push(ign(cmd(&["rmdir", dot1x::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    c
}

/// nftables-filtret i varje MLAG-switch. Open vSwitchs filter sitter på
/// gränssnitten, så det kan bara läggas när de finns (`ovs`).
fn mlag_filter(t: &Topology, ovs: bool) -> Vec<Cmd> {
    mlag::guards(t)
        .into_iter()
        .filter(|(id, _)| bond::is_ovs(t, *id) == ovs)
        .map(|(id, pairs)| cmd(&["nft", &mlag::guard_script(id, ovs, &pairs)]))
        .collect()
}

/// Ingen inlärning på porten mot den andra switchen, och vakterna.
fn mlag_start(t: &Topology) -> Vec<Cmd> {
    let mut c: Vec<Cmd> = mlag::learning_ports(t)
        .into_iter()
        .map(|(_, port)| {
            cmd(&[
                "ip",
                "link",
                "set",
                &port,
                "type",
                "bridge_slave",
                "learning",
                "off",
                "fdb_flush",
            ])
        })
        .collect();
    for w in mlag::watchers(t) {
        c.push(cmd_v(mlag::watch_argv(&w)));
    }
    c
}

/// Vakterna stoppas (och öppnar det de stängt), portarna lär sig igen och
/// filtren tas bort.
fn mlag_stop(t: &Topology) -> Vec<Cmd> {
    let guards = mlag::guards(t);
    let mut c: Vec<Cmd> = mlag::watchers(t)
        .iter()
        .map(|w| ign(cmd_v(mlag::stop_argv(w.id))))
        .collect();
    c.extend(mlag::learning_ports(t).into_iter().map(|(_, port)| {
        ign(cmd(&[
            "ip",
            "link",
            "set",
            &port,
            "type",
            "bridge_slave",
            "learning",
            "on",
        ]))
    }));
    c.extend(guards.iter().map(|(id, _)| {
        let family = if bond::is_ovs(t, *id) { "netdev" } else { "bridge" };
        ign(cmd(&[
            "nft",
            &format!("delete table {family} {}", mlag::table_name(*id)),
        ]))
    }));
    c
}

/// `ovs-vsctl add-bond`, med samma VLAN på bond-porten som på en vanlig port.
fn ovs_add_bond(
    bridge: &str,
    name: &str,
    members: &[(String, bool)],
    mode: BondMode,
    ep: &Endpoint,
    lacp: Option<&(String, u32, Vec<LinkId>)>,
    customer: bool,
) -> Vec<String> {
    // Med en enda kabel finns inget bond: en vanlig port med LACP, som då
    // heter som gränssnittet.
    let single = lacp.is_some() && members.len() == 1;
    let port = if single { &members[0].0 } else { name };
    let add = if single { "add-port" } else { "add-bond" };
    let mut a: Vec<String> = ["ovs-vsctl", "--may-exist", add, bridge, port]
        .map(String::from)
        .to_vec();
    if single {
        a.extend(["--", "set", "port", port].map(String::from));
    } else {
        a.extend(members.iter().map(|m| m.0.clone()));
    }
    match mode {
        BondMode::Lacp => {
            if !single {
                a.push("bond_mode=balance-tcp".into());
            }
            a.extend(["lacp=active", "other_config:lacp-time=fast"].map(String::from));
        }
        BondMode::ActiveBackup => {
            a.push("bond_mode=active-backup".into());
            // Samma kabel som den andra sidan väljer (se `primary` ovan).
            if let Some((first, _)) = members.first() {
                a.push(format!("other_config:bond-primary={first}"));
            }
        }
    }
    match ep.iface.vlan {
        VlanMode::Access(v) if customer => a.extend(qinq::ovs_port_args(v)),
        _ => a.extend(vlan_arg(&ep.iface.vlan)),
    }
    // Samma LACP-identitet på båda switcharna, och eget portnummer per kabel.
    if let Some((mac, key, links)) = lacp {
        a.push(format!("other_config:lacp-system-id={mac}"));
        // Linux skickar 65535; Open vSwitch drar annars av ett för ett bond.
        a.push("other_config:lacp-system-priority=65535".into());
        for (m, link) in members.iter().zip(links) {
            a.extend(["--", "set", "interface", &m.0].map(String::from));
            a.push(format!("other_config:lacp-aggregation-key={key}"));
            a.push(format!("other_config:lacp-port-id={}", link % 65535 + 1));
        }
    }
    a
}

/// Steget för DHCP snooping och ARP-inspektion.
const PD_STEP: &str = "Prefixdelegering";
const SNOOP_STEP: &str = "DHCP snooping och ARP-inspektion";
const NETEM_STEP: &str = "Kabelegenskaper";
const QOS_STEP: &str = "QoS";

/// En kabelände med QoS.
struct QosEnd {
    link: LinkId,
    at: crate::model::Placement,
    qos: crate::qos::Qos,
}

/// Alla kabeländar vars gränssnitt har QoS och ligger i en egen namnrymd.
fn qos_ends(t: &Topology) -> Vec<QosEnd> {
    let mut out = Vec::new();
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(qos) = ep.iface.qos.as_ref().filter(|q| !q.is_empty()) else {
                continue;
            };
            if !t.is_here(ep.node)
                || !t.node(ep.node).is_some_and(crate::qos::applies)
                || bond::part_of(t, l.id, ep.node).is_some()
            {
                continue;
            }
            if let Some(at) = t.placement(ep, peer).filter(|p| p.ns.is_some()) {
                out.push(QosEnd {
                    link: l.id,
                    at,
                    qos: qos.clone(),
                });
            }
        }
    }
    out
}

/// Köerna på en kabelände (`tc`-kommandon utan namnrymd), för ett gränssnitt
/// utan rotkö: QoS-trädet, kabelns netem eller ingenting.
fn shaping(
    t: &Topology,
    loops: &std::collections::BTreeSet<LinkId>,
    opts: &PlanOptions,
    link: LinkId,
    at: &crate::model::Placement,
) -> Vec<Vec<String>> {
    let mut cable = stp::effective_netem(t, loops, link);
    if opts.no_netem {
        // Utan sch_netem blir bara bandbredden kvar, och den sköter HTB.
        cable = cable.map(|n| netem::Netem {
            rate_kbit: n.rate_kbit,
            ..Default::default()
        });
    }
    match qos_ends(t).into_iter().find(|q| q.link == link && q.at == *at) {
        Some(q) => q.qos.argv(&at.ifname, cable),
        None => cable
            .filter(|_| !opts.no_netem)
            .map(|n| netem::replace_argv(&at.ifname, &n))
            .into_iter()
            .collect(),
    }
}

/// Uppdateringen av QoS (och av kabelegenskaperna på gränssnitt som har QoS):
/// köträdet byts, och varken kabeln eller noden rörs. Det andra värdet är det
/// gamla tillståndet, som läggs tillbaka om uppdateringen misslyckas.
fn qos_changes(
    old: &Topology,
    new: &Topology,
    opts: &PlanOptions,
    rebuilt: &HashSet<LinkId>,
) -> (Vec<Cmd>, Vec<Cmd>) {
    let (mut c, mut restore) = (Vec::new(), Vec::new());
    let (old_loops, new_loops) = (stp::unprotected_loops(old), stp::unprotected_loops(new));
    let (old_ends, new_ends) = (qos_ends(old), qos_ends(new));
    for l in new.links.iter().filter(|l| !rebuilt.contains(&l.id)) {
        if old.link(l.id).is_none() {
            continue;
        }
        let mut ends: Vec<&crate::model::Placement> = Vec::new();
        for q in old_ends.iter().chain(&new_ends).filter(|q| q.link == l.id) {
            if !ends.contains(&&q.at) {
                ends.push(&q.at);
            }
        }
        for at in ends {
            let before = shaping(old, &old_loops, opts, l.id, at);
            let after = shaping(new, &new_loops, opts, l.id, at);
            if before == after {
                continue;
            }
            let ns = at.ns.as_deref();
            let res = Resource::new(ResKind::Link, &at.ifname, ns);
            let del = in_ns_v(ns, netem::del_argv(&at.ifname)).argv;
            let mut x = ign(cmd_v(del.clone()));
            x.res = Some(res.clone());
            x.effect = Effect::Delete;
            c.push(x);
            for (i, a) in after.into_iter().enumerate() {
                let mut x = in_ns_v(ns, a);
                x.res = Some(res.clone());
                x.effect = Effect::Change;
                // Rotkön tar med sig resten när den tas bort.
                x.undo = (i == 0).then(|| del.clone());
                c.push(x);
            }
            restore.push(ign(cmd_v(del)));
            restore.extend(before.into_iter().map(|a| ign(in_ns_v(ns, a))));
        }
    }
    (c, restore)
}

/// Gränssnitten som får kabelns netem-kö: båda ändarna av ett veth-par, och
/// TAP- eller VXLAN-enheten till en VM eller Azure-VM (då bara mot VM:en).
/// Ett befintligt gränssnitt (datorns eget kort) får aldrig någon.
pub(crate) fn netem_ends(t: &Topology, l: &crate::model::Link) -> Vec<crate::model::Placement> {
    match classify(t, &l.a, &l.b) {
        LinkKind::Veth(a, b) => [(a, b), (b, a)]
            .into_iter()
            .filter(|(e, _)| t.is_here(e.node))
            .filter_map(|(e, peer)| t.placement(e, peer))
            .collect(),
        LinkKind::Single { owner, single } => {
            let built = t.node(single.node).is_some_and(|n| {
                n.kind == NodeKind::Vm || (n.kind.is_cloud() && cloud_active(t, n).is_some())
            });
            t.placement(owner, single).filter(|_| built).into_iter().collect()
        }
        LinkKind::None => Vec::new(),
    }
}

/// Uppdateringen av kablar som bara fått andra egenskaper: kön byts eller tas
/// bort, och kabeln rörs inte. Ångra ger tillbaka det gamla värdet.
fn netem_changes(old: &Topology, new: &Topology, rebuilt: &HashSet<LinkId>) -> Vec<Cmd> {
    let mut c = Vec::new();
    let (old_loops, new_loops) = (stp::unprotected_loops(old), stp::unprotected_loops(new));
    // Ändar med QoS sköter `qos_changes`.
    let queued: Vec<crate::model::Placement> = qos_ends(old)
        .into_iter()
        .chain(qos_ends(new))
        .map(|q| q.at)
        .collect();
    for l in new.links.iter().filter(|l| !rebuilt.contains(&l.id)) {
        if old.link(l.id).is_none() {
            continue;
        }
        let before = stp::effective_netem(old, &old_loops, l.id);
        let after = stp::effective_netem(new, &new_loops, l.id);
        if before == after {
            continue;
        }
        for p in netem_ends(new, l).into_iter().filter(|p| !queued.contains(p)) {
            let ns = p.ns.as_deref();
            let set = |v: &Option<netem::Netem>| {
                let argv = match v {
                    Some(n) => netem::replace_argv(&p.ifname, n),
                    None => netem::del_argv(&p.ifname),
                };
                in_ns_v(ns, argv)
            };
            let mut x = set(&after);
            // Kön kan redan saknas (t.ex. byggd på en kärna utan netem).
            x.ignore_error = after.is_none();
            x.res = Some(Resource::new(ResKind::Link, &p.ifname, ns));
            x.effect = Effect::Change;
            x.undo = Some(set(&before).argv);
            c.push(x);
        }
    }
    c
}

/// Vad en delplan gäller: `None` = allt.
#[derive(Clone)]
struct Sel {
    nodes: Option<HashSet<NodeId>>,
    links: Option<HashSet<LinkId>>,
    /// Orörda noder vars rutter ska läggas om.
    route: HashSet<NodeId>,
    /// Orörda värdar vars tunnlar ska skapas om.
    vx: HashSet<NodeId>,
    /// Orörda noder vars DHCP-processer ska startas om.
    dhcp: HashSet<NodeId>,
    /// Orörda noder vars tjänster ska startas om.
    svc: HashSet<NodeId>,
    /// Orörda switchar vars port security-regler ska skrivas om.
    ps: HashSet<NodeId>,
    /// Orörda noder vars routingdemoner ska startas om.
    frr: HashSet<NodeId>,
    /// Orörda switchar vars RSTP-tjänst ska startas om.
    rstp: HashSet<NodeId>,
    /// Orörda noder vars lldpd ska startas om.
    lldp: HashSet<NodeId>,
    /// Orörda noder vars flödesexport ska startas om.
    flow: HashSet<NodeId>,
    /// Gatewayer vars policy ska läsas om.
    zt_policy: HashSet<NodeId>,
    /// Noder vars skydd bakom en gateway ska skrivas om.
    zt_protect: HashSet<NodeId>,
    /// Orörda datorer vars DNS-vidarebefordrare ska startas om.
    dns_fwd: HashSet<NodeId>,
    /// Orörda routrar vars DNS-regler ska skrivas om.
    dns_policy: HashSet<NodeId>,
    /// Noder vars loggkälla till SIEM ska startas om.
    siem: HashSet<NodeId>,
    /// Orörda noder vars brandvägg ska skrivas om (loggen till SIEM).
    fw: HashSet<NodeId>,
    /// Orörda noder vars mätvärdesexportör ska startas om.
    metrics: HashSet<NodeId>,
    /// Prometheus-servrar vars mål eller regler ska skrivas om.
    metrics_files: HashSet<NodeId>,
    /// Orörda noder vars SSH-relä ska startas eller stoppas.
    ssh: HashSet<NodeId>,
    /// Orörda noder vars relä till AAA-servrarna ska startas eller stoppas.
    aaa: HashSet<NodeId>,
    /// Byggs 802.1X-delen om (alla switchar och inloggningar på en gång)?
    dot1x: bool,
    /// Byggs MLAG-filtren och vakterna om?
    mlag: bool,
    /// Kubernetes-kluster vars appar ska skrivas om (noderna kör vidare).
    apps: HashSet<String>,
    /// Kluster som hade Ingress, regler eller volymer före ändringen: det
    /// som tagits bort ska också bort ur klustret.
    apps_prune: HashSet<String>,
    /// Switchar vars DHCP snooping byggs om (`None` = alla).
    snoop: Option<HashSet<NodeId>>,
    /// Switchar vars portspegling byggs om (`None` = alla).
    span: Option<HashSet<NodeId>>,
    /// Orörda noder vars keepalived ska startas om.
    vrrp: HashSet<NodeId>,
    hsrp: HashSet<NodeId>,
    /// Orörda noder vars EIGRP-tjänst ska startas om.
    eigrp: HashSet<NodeId>,
    /// Orörda noder vars PPPoE ska startas om.
    pppoe: HashSet<NodeId>,
    /// Orörda noder vars SRv6-rutter ska läggas om.
    srv6: HashSet<NodeId>,
    /// Orörda noder vars prefixdelegering ska startas om.
    pd: HashSet<NodeId>,
    /// Orörda kunder vars `dhclient` ska begära om prefixet.
    pdkick: HashSet<NodeId>,
    /// Orörda noder vars access-listor eller NAT-lista ska läsas in igen.
    acl: HashSet<NodeId>,
    /// Kablar som ligger kvar men ska få nya MACsec-nycklar.
    macsec: HashSet<LinkId>,
    /// Byggs det trådlösa nätet om (alla accesspunkter och datorer på en
    /// gång)?
    wifi: bool,
    /// Byggs SD-WAN om (alla medlemmar på en gång: tunnlarna får nya nycklar)?
    sdwan: bool,
    /// Orörda noder vars gästportal ska startas om.
    portal: HashSet<NodeId>,
    /// Gränssnitt vars inloggade gäster ska kastas ut.
    flush: Vec<(NodeId, String)>,
}

impl Sel {
    fn all() -> Sel {
        Sel {
            nodes: None,
            links: None,
            route: HashSet::new(),
            vx: HashSet::new(),
            dhcp: HashSet::new(),
            svc: HashSet::new(),
            ps: HashSet::new(),
            frr: HashSet::new(),
            rstp: HashSet::new(),
            lldp: HashSet::new(),
            flow: HashSet::new(),
            zt_policy: HashSet::new(),
            zt_protect: HashSet::new(),
            dns_fwd: HashSet::new(),
            dns_policy: HashSet::new(),
            siem: HashSet::new(),
            fw: HashSet::new(),
            metrics: HashSet::new(),
            metrics_files: HashSet::new(),
            ssh: HashSet::new(),
            aaa: HashSet::new(),
            dot1x: true,
            mlag: true,
            snoop: None,
            span: None,
            vrrp: HashSet::new(),
            hsrp: HashSet::new(),
            eigrp: HashSet::new(),
            pppoe: HashSet::new(),
            srv6: HashSet::new(),
            pd: HashSet::new(),
            pdkick: HashSet::new(),
            acl: HashSet::new(),
            macsec: HashSet::new(),
            wifi: true,
            sdwan: true,
            portal: HashSet::new(),
            flush: Vec::new(),
            apps: HashSet::new(),
            apps_prune: HashSet::new(),
        }
    }
    /// Urvalet inskränkt till noderna på datorn delplanen gäller och kablarna
    /// som rör dem (se `crate::machines`).
    fn here(&self, t: &Topology) -> Sel {
        let nodes = |set: &HashSet<NodeId>| -> HashSet<NodeId> {
            set.iter().copied().filter(|id| t.is_here(*id)).collect()
        };
        let chosen = |set: &Option<HashSet<NodeId>>| {
            Some(
                t.nodes
                    .iter()
                    .map(|n| n.id)
                    .filter(|id| set.as_ref().is_none_or(|s| s.contains(id)) && t.is_here(*id))
                    .collect::<HashSet<_>>(),
            )
        };
        let any_here =
            |f: &dyn Fn(&Node) -> bool| t.here.is_none() || t.nodes.iter().any(|n| t.is_here(n.id) && f(n));
        if t.here.is_none() {
            return self.clone();
        }
        Sel {
            sdwan: self.sdwan,
            portal: nodes(&self.portal),
            flush: self.flush.iter().filter(|f| t.is_here(f.0)).cloned().collect(),
            nodes: chosen(&self.nodes),
            links: Some(
                t.links
                    .iter()
                    .filter(|l| self.link(l.id) && (t.is_here(l.a.node) || t.is_here(l.b.node)))
                    .map(|l| l.id)
                    .collect(),
            ),
            route: nodes(&self.route),
            vx: nodes(&self.vx),
            dhcp: nodes(&self.dhcp),
            svc: nodes(&self.svc),
            ps: nodes(&self.ps),
            frr: nodes(&self.frr),
            lldp: nodes(&self.lldp),
            flow: nodes(&self.flow),
            zt_policy: nodes(&self.zt_policy),
            zt_protect: nodes(&self.zt_protect),
            dns_fwd: nodes(&self.dns_fwd),
            dns_policy: nodes(&self.dns_policy),
            siem: nodes(&self.siem),
            fw: nodes(&self.fw),
            metrics: nodes(&self.metrics),
            metrics_files: nodes(&self.metrics_files),
            ssh: nodes(&self.ssh),
            aaa: nodes(&self.aaa),
            rstp: nodes(&self.rstp),
            vrrp: nodes(&self.vrrp),
            hsrp: nodes(&self.hsrp),
            eigrp: nodes(&self.eigrp),
            apps: self.apps.clone(),
            apps_prune: self.apps_prune.clone(),
            pppoe: nodes(&self.pppoe),
            srv6: nodes(&self.srv6),
            pd: nodes(&self.pd),
            pdkick: nodes(&self.pdkick),
            acl: nodes(&self.acl),
            macsec: self.macsec.clone(),
            snoop: chosen(&self.snoop),
            span: chosen(&self.span),
            dot1x: self.dot1x && any_here(&|n| dot1x::involved(t, n)),
            mlag: self.mlag && any_here(&|n| mlag::watchers(t).iter().any(|w| w.id == n.id)),
            wifi: self.wifi && any_here(&|n| wifi::ap(n).is_some() || t.links_of(n.id).any(|l| l.is_radio())),
        }
    }
    fn snoops(&self, id: NodeId) -> bool {
        self.snoop.as_ref().is_none_or(|s| s.contains(&id))
    }
    fn mirrors(&self, id: NodeId) -> bool {
        self.span.as_ref().is_none_or(|s| s.contains(&id))
    }
    fn node(&self, id: NodeId) -> bool {
        self.nodes.as_ref().is_none_or(|s| s.contains(&id))
    }
    fn link(&self, id: LinkId) -> bool {
        self.links.as_ref().is_none_or(|s| s.contains(&id))
    }
}

/// `ip route VERB ...` för en statisk rutt, om den ska läggas in.
fn static_route<'a>(n: &Node, r: &'a crate::model::Route, verb: &'a str) -> Option<Vec<&'a str>> {
    let (dest, via, dev) = (r.dest.trim(), r.via.trim(), r.dev.trim());
    if dest.is_empty() || (n.ns.disable_ipv6 && (is_v6(dest) || is_v6(via))) {
        return None;
    }
    let mut a = vec!["ip", "route", verb, dest];
    if !via.is_empty() {
        a.extend(["via", via]);
    }
    if !dev.is_empty() {
        a.extend(["dev", dev]);
    }
    if vrf::defined(n, &r.vrf) {
        a.extend(["vrf", &r.vrf]);
    } else if !r.vrf.is_empty() {
        // VRF:en finns inte: rutten ska inte hamna i fel tabell.
        return None;
    }
    // `proto static` så att routtabellen kan visa dem som statiska.
    a.extend(["proto", "static"]);
    Some(a)
}

/// Samma plats i kärnans routtabell: där får bara en statisk rutt plats.
fn route_slot(r: &crate::model::Route) -> (&str, &str) {
    let dest = match r.dest.trim() {
        "0.0.0.0/0" => "default",
        "default" if is_v6(&r.via) => "::/0",
        d => d,
    };
    (dest, r.vrf.as_str())
}

/// Ändrade statiska rutter på routrar som inte byggs om: de borttagna tas
/// bort, de nya läggs in, och det som en borttagen rutt skymde kommer tillbaka.
fn route_changes(old: &Topology, new: &Topology, ids: &[NodeId]) -> Vec<Cmd> {
    let mut c = Vec::new();
    for id in ids {
        let (Some(o), Some(n)) = (old.node(*id), new.node(*id)) else {
            continue;
        };
        if !new.is_here(n.id) {
            continue;
        }
        let ns = Some(n.name.as_str());
        let gone: Vec<_> = o.ns.routes.iter().filter(|r| !n.ns.routes.contains(r)).collect();
        for r in &gone {
            if let Some(a) = static_route(o, r, "del") {
                c.push(ign(in_ns(ns, &a)));
            }
        }
        let freed: HashSet<_> = gone.iter().map(|r| route_slot(r)).collect();
        for (gw, slot) in [(&n.ns.gateway, "default"), (&n.ns.gateway6, "::/0")] {
            let gw = gw.trim();
            if !gw.is_empty() && !(n.ns.disable_ipv6 && is_v6(gw)) && freed.contains(&(slot, "")) {
                c.push(in_ns(
                    ns,
                    &["ip", "route", "replace", "default", "via", gw, "proto", "static"],
                ));
            }
        }
        // En ny rutt får inte heller skymma den som står sist med samma mål.
        let added: HashSet<_> =
            n.ns.routes
                .iter()
                .filter(|r| !o.ns.routes.contains(r))
                .map(route_slot)
                .collect();
        for r in &n.ns.routes {
            if !freed.contains(&route_slot(r)) && !added.contains(&route_slot(r)) {
                continue;
            }
            if let Some(a) = static_route(n, r, "replace") {
                c.push(in_ns(ns, &a));
            }
        }
    }
    c
}

/// Kommandona som tar datorn från `old` (det som är byggt) till `new`, och rör bara det som ändrats.
///
/// Objekt identifieras med id och byggs om i sin helhet när något utom
/// positionen ändrats. En länk som rör en ändrad nod räknas också som ändrad.
pub fn diff_plan(old: &Topology, new: &Topology, opts: &PlanOptions) -> Plan {
    if new.here.is_none() && (crate::machines::used(old) || crate::machines::used(new)) {
        return crate::machines::diff_plan(old, new, opts);
    }
    let (old, new) = (&*voip::effective(old), &*voip::effective(new));
    let mut dn: HashSet<NodeId> = HashSet::new();
    let mut dhcp_changed: HashSet<NodeId> = HashSet::new();
    let mut svc_changed: HashSet<NodeId> = HashSet::new();
    let mut roas_changed: Vec<NodeId> = Vec::new();
    let mut rerouted: Vec<NodeId> = Vec::new();
    let mut vrrp_changed: HashSet<NodeId> = HashSet::new();
    let mut hsrp_changed: HashSet<NodeId> = HashSet::new();
    // EIGRP:s inställningar beror även på kablar, adresser och rutter.
    let mut eigrp_changed: HashSet<NodeId> = old
        .nodes
        .iter()
        .filter_map(|o| {
            let n = new.node(o.id)?;
            (eigrp::conf(old, o) != eigrp::conf(new, n)).then_some(o.id)
        })
        .collect();
    let mut acl_changed: HashSet<NodeId> = HashSet::new();
    let mut pppoe_changed: HashSet<NodeId> = HashSet::new();
    for o in &old.nodes {
        match new.node(o.id) {
            None => {
                dn.insert(o.id);
            }
            Some(n) => {
                let mut o2 = o.clone();
                o2.pos = n.pos;
                o2.lldp = n.lldp;
                // Nyckelkedjorna bygger ingenting förrän en kabel använder dem.
                o2.mka = n.mka.clone();
                // Flödesexporten startas om för sig.
                o2.flow_export = n.flow_export.clone();
                // SSH: servern läser inställningarna själv, reläet startas för sig.
                o2.ssh = n.ssh.clone();
                // Grafanas filer och monteringar ligger fast: byt ut noden.
                if n.container.grafana
                    && crate::matvarden::grafana::data_source(old, o)
                        != crate::matvarden::grafana::data_source(new, n)
                {
                    dn.insert(o.id);
                }
                // Exportören också.
                o2.metrics = n.metrics.clone();
                // Adresser och rutter inuti Azure-VM:en sätts av Anslut, inte av tunneln.
                o2.azure.addrs = n.azure.addrs.clone();
                o2.azure.routes = n.azure.routes.clone();
                o2.aws.addrs = n.aws.addrs.clone();
                o2.aws.routes = n.aws.routes.clone();
                o2.aws.name = n.aws.name.clone();
                // Det mesta om en VM gäller först när den startas. Bara det som
                // nätet bygger på byter ut noden, annars tappar en VM som kör
                // sina nätkort när till exempel minnet ändras.
                o2.vm = crate::model::VmConfig {
                    mac: o.vm.mac.clone(),
                    netboot: o.vm.netboot,
                    system: o.vm.system,
                    ..n.vm.clone()
                };
                // DHCP-inställningar startar bara om DHCP-processerna, inte noden.
                o2.ns.dhcp_servers = n.ns.dhcp_servers.clone();
                o2.ns.dhcp_relay = n.ns.dhcp_relay.clone();
                o2.ns.ra = n.ns.ra.clone();
                // Gästportalen startas om för sig, inte noden.
                o2.ns.portals = n.ns.portals.clone();
                if o.ns.dhcp_servers != n.ns.dhcp_servers
                    || o.ns.dhcp_relay != n.ns.dhcp_relay
                    || o.ns.ra != n.ns.ra
                {
                    dhcp_changed.insert(o.id);
                }
                // DNS-reglerna skrivs om för sig, inte routern.
                o2.ns.dns_policy = n.ns.dns_policy.clone();
                // Tjänsterna startas om när inställningarna ändras, inte noden.
                o2.ns.services = n.ns.services.clone();
                o2.ns.phone = n.ns.phone.clone();
                o2.ns.iot = n.ns.iot.clone();
                o2.ns.plc = n.ns.plc.clone();
                o2.ns.hmi = n.ns.hmi.clone();
                o2.ns.modbus_filter = n.ns.modbus_filter.clone();
                // Zonen är bara en märkning och bygger ingenting.
                o2.ns.purdue = n.ns.purdue;
                o2.ns.ntp_servers = n.ns.ntp_servers.clone();
                o2.ns.syslog_server = n.ns.syslog_server.clone();
                o2.ns.syslog_tcp = n.ns.syslog_tcp;
                // Gatewayens policy läses om för sig (se nedan).
                let plain = |s: &[crate::model::Service]| -> Vec<crate::model::Service> {
                    without_roas(s)
                        .into_iter()
                        .map(|mut x| {
                            x.zt = None;
                            x
                        })
                        .collect()
                };
                if plain(&o.ns.services) != plain(&n.ns.services)
                    || o.ns.ntp_servers != n.ns.ntp_servers
                    || o.ns.syslog_server != n.ns.syslog_server
                    || o.ns.syslog_tcp != n.ns.syslog_tcp
                    // Loggsändaren följer portalens logg.
                    || (!n.ns.syslog_server.is_empty()
                        && crate::gastportal::enabled(o) != crate::gastportal::enabled(n))
                {
                    svc_changed.insert(o.id);
                } else if !o
                    .ns
                    .services
                    .iter()
                    .map(|s| &s.roas)
                    .eq(n.ns.services.iter().map(|s| &s.roas))
                {
                    // Nya ROA:er läser RPKI-servern in utan att startas om.
                    roas_changed.push(o.id);
                }
                // 802.1X byggs om för sig nedan, inte switchen.
                o2.switch.dot1x = n.switch.dot1x.clone();
                // Portspeglingen byggs om för sig.
                o2.switch.mirrors = n.switch.mirrors.clone();
                // Snoopingen byggs om för sig.
                o2.switch.snooping = n.switch.snooping.clone();
                // Börjar eller slutar noden använda IPv6 ska sysctl och brandvägg
                // sättas om, så noden byggs om.
                // Routingen startas om nedan om konfigurationen ändras, inte noden.
                o2.ns.routing = n.ns.routing.clone();
                // Utom EVPN, vars bryggor och loopback byggs med noden.
                o2.ns.routing.evpn = o.ns.routing.evpn.clone();
                // Och MPLS-loopbacken, när den byts (annars blir den gamla kvar).
                let loopback = |n: &Node| (crate::mpls::underlay_loopback(n), crate::mpls::loopback6(n));
                if loopback(o) != loopback(n) {
                    o2.ns.routing.mpls = o.ns.routing.mpls.clone();
                }
                // keepalived startas om för sig, inte noden.
                o2.ns.vrrp = n.ns.vrrp.clone();
                if o.ns.vrrp != n.ns.vrrp {
                    vrrp_changed.insert(o.id);
                }
                o2.ns.hsrp = n.ns.hsrp.clone();
                if o.ns.hsrp != n.ns.hsrp {
                    hsrp_changed.insert(o.id);
                }
                // Prefixdelegeringen startas om för sig.
                o2.ns.pd_server = n.ns.pd_server.clone();
                o2.ns.pd_client = n.ns.pd_client.clone();
                o2.ns.eigrp = n.ns.eigrp.clone();
                // PPPoE startas också om för sig.
                o2.ns.ap = n.ns.ap.clone();
                o2.ns.pppoe = n.ns.pppoe.clone();
                o2.ns.pppoe_server = n.ns.pppoe_server.clone();
                if o.ns.pppoe != n.ns.pppoe || o.ns.pppoe_server != n.ns.pppoe_server {
                    pppoe_changed.insert(o.id);
                }
                // Access-listorna läses in för sig, inte noden.
                o2.ns.acls = n.ns.acls.clone();
                o2.ns.acl_bind = n.ns.acl_bind.clone();
                o2.ns.nat_list = n.ns.nat_list.clone();
                // Open vSwitch i användarläge: `fail_mode` sätts när bryggan
                // skapas (ett byte senare tömmer alla flöden).
                let secure_changed = opts.ovs_userspace
                    && n.kind == NodeKind::OvsSwitch
                    && dot1x::ports(old, o).is_empty() != dot1x::ports(new, n).is_empty();
                // Statiska rutter på en router läggs om utan att den byggs
                // om, så att en SSH-session mot den överlever.
                if n.kind == NodeKind::Router
                    && !wan::enabled(o)
                    && !wan::enabled(n)
                    && o.ns.routes != n.ns.routes
                {
                    o2.ns.routes = n.ns.routes.clone();
                    rerouted.push(o.id);
                }
                // Bryggan i en värd finns bara om något kopplas till den.
                if o2 != *n
                    || secure_changed
                    || old.ipv6_on(o.id) != new.ipv6_on(n.id)
                    || needs_bridge(old, o) != needs_bridge(new, n)
                {
                    dn.insert(o.id);
                }
            }
        }
    }
    for n in &new.nodes {
        if old.node(n.id).is_none() {
            dn.insert(n.id);
        }
    }
    // Växelns filer byggs av telefonerna och telefonens av växeln: ändras de
    // startas tjänsten om.
    for n in &new.nodes {
        let Some(o) = old.node(n.id) else { continue };
        let files = |t: &Topology, n: &Node| {
            let mut v: Vec<String> = Vec::new();
            for (i, s) in n.ns.services.iter().enumerate() {
                if s.kind == crate::model::ServiceKind::Pbx {
                    v.extend(voip::pbx::setup_argv(t, n, i));
                }
            }
            if n.ns
                .services
                .iter()
                .any(|s| s.kind == crate::model::ServiceKind::Mqtt)
            {
                for (i, s) in n.ns.services.iter().enumerate() {
                    if s.kind == crate::model::ServiceKind::Mqtt {
                        v.extend(crate::iot::broker::setup_argv(t, n, i));
                        v.extend(crate::iot::broker::start_argv(n, i));
                    }
                }
            }
            for (i, s) in n.ns.services.iter().enumerate() {
                if crate::waf::is_waf(s) {
                    v.extend(crate::waf::setup_argv(t, n, i));
                }
            }
            if n.ns.iot.is_some() {
                v.extend(crate::iot::device::setup_argv(t, n));
            }
            // RADIUS-serverns klienter är enheterna som frågar den.
            v.extend(
                radius::admin_clients(t, n)
                    .into_iter()
                    .map(|(name, ip)| format!("{name} {ip}")),
            );
            for role in crate::modbus::device::roles(n) {
                v.extend(crate::modbus::device::setup_argv(t, n, role));
            }
            if n.ns.phone.is_some() {
                v.extend(voip::phone::setup_argv(t, n));
                v.extend(voip::phone::sound_argv(n));
                v.extend(voip::phone::bridge_argv(t, n).unwrap_or_default());
            }
            v
        };
        if files(old, o) != files(new, n) {
            svc_changed.insert(n.id);
        }
    }
    let (apps_changed, forget) = k8s_diff(old, new, &mut dn);
    // Regler och länktabeller försvinner med gränssnitten: en nod med dem
    // byggs om när någon av dess kablar ändras.
    for n in new
        .nodes
        .iter()
        .filter(|n| wan::enabled(n) || evpn::of(n).is_some() || crate::mpls::of(n).is_some())
    {
        let cables = |t: &Topology| -> Vec<crate::model::Link> {
            t.links_of(n.id)
                .map(|l| {
                    let mut l = l.clone();
                    l.netem = Default::default();
                    l
                })
                .collect()
        };
        if cables(old) != cables(new) {
            dn.insert(n.id);
        }
    }
    let mut dl: HashSet<LinkId> = HashSet::new();
    // Ändrade kabelegenskaper byter bara kön och bygger inte om kabeln.
    let same_cable = |a: Option<&crate::model::Link>, b: &crate::model::Link| {
        a.is_some_and(|a| {
            let mut a = a.clone();
            a.netem = b.netem;
            // Nya MACsec-nycklar startar bara om MKA; enheterna ligger kvar.
            if rekey(&a, b) {
                a.macsec = b.macsec.clone();
            }
            // Köerna byts för sig (`qos_changes`).
            a.a.iface.qos = b.a.iface.qos.clone();
            a.b.iface.qos = b.b.iface.qos.clone();
            // 802.1X byggs om för sig nedan.
            a.a.iface.dot1x = b.a.iface.dot1x;
            a.b.iface.dot1x = b.b.iface.dot1x;
            a.a.iface.eap = b.a.iface.eap.clone();
            a.b.iface.eap = b.b.iface.eap.clone();
            // Portarna på ett nätverkssystem får sina adresser inuti VM:en.
            let system = |id| {
                [old, new]
                    .iter()
                    .all(|t| t.node(id).is_some_and(|n| n.system().is_some()))
            };
            if system(b.a.node) {
                a.a.iface.addrs = b.a.iface.addrs.clone();
            }
            if system(b.b.node) {
                a.b.iface.addrs = b.b.iface.addrs.clone();
            }
            a == *b
        })
    };
    let touches = |l: &crate::model::Link| dn.contains(&l.a.node) || dn.contains(&l.b.node);
    // En kabel mellan datorer byggs om när adresserna ändras.
    let moved = |l: &crate::model::Link| {
        new.link(l.id)
            .is_some_and(|n| crate::machines::tunnel(old, l) != crate::machines::tunnel(new, n))
    };
    for l in &old.links {
        if !same_cable(new.link(l.id), l) || touches(l) || moved(l) {
            dl.insert(l.id);
        }
    }
    for l in &new.links {
        if !same_cable(old.link(l.id), l) || touches(l) || old.link(l.id).is_some_and(moved) {
            dl.insert(l.id);
        }
    }
    // Ett bond byggs om i sin helhet: ändras en kabel i det, eller byter det
    // medlemmar, rivs och byggs alla dess kablar.
    let all_groups: Vec<bond::Group> = bond::groups(old).into_iter().chain(bond::groups(new)).collect();
    loop {
        let before = dl.len();
        for g in &all_groups {
            if g.links.iter().any(|id| dl.contains(id)) {
                dl.extend(g.links.iter().copied());
            }
        }
        if dl.len() == before {
            break;
        }
    }
    // Det trådlösa byggs om i sin helhet när något i det ändrats eller när en
    // av dess noder eller kablar byggs om: korten hör till accesspunktens
    // namnrymd.
    let wireless = |t: &Topology, id: NodeId| {
        t.node(id).is_some_and(|n| wifi::ap(n).is_some()) || t.links_of(id).any(|l| l.is_radio())
    };
    let wifi_changed = (wifi::involved(old) || wifi::involved(new))
        && (wifi::signature(old) != wifi::signature(new)
            || dn.iter().any(|id| wireless(old, *id) || wireless(new, *id))
            || [old, new].iter().any(|t| {
                t.links
                    .iter()
                    .filter(|l| dl.contains(&l.id))
                    .any(|l| l.is_radio() || [l.a.node, l.b.node].iter().any(|id| wireless(t, *id)))
            }));
    if wifi_changed {
        for t in [old, new] {
            dl.extend(t.links.iter().filter(|l| l.is_radio()).map(|l| l.id));
        }
    }
    let rekeyed: HashSet<LinkId> = new
        .links
        .iter()
        .filter(|l| !dl.contains(&l.id))
        .filter(|l| old.link(l.id).is_some_and(|o| o.macsec != l.macsec))
        .map(|l| l.id)
        .collect();

    // Orörda switchar vars port security ändras (en port får eller tappar
    // regler): bara nft-reglerna eller OpenFlow-flödena skrivs om, inte
    // bryggan.
    let ps_of = |t: &Topology, l: &crate::model::Link, id: NodeId| {
        if t.node(id).is_none_or(|n| !n.kind.is_switch()) {
            return None;
        }
        l.ends_for(id).and_then(|(ep, _)| ep.iface.port_security.clone())
    };
    let mut ps: HashSet<NodeId> = HashSet::new();
    for l in &new.links {
        for id in [l.a.node, l.b.node] {
            let before = old.link(l.id).and_then(|o| ps_of(old, o, id));
            if before != ps_of(new, l, id) {
                ps.insert(id);
            }
        }
    }
    for l in &old.links {
        if new.link(l.id).is_none() {
            for id in [l.a.node, l.b.node] {
                if ps_of(old, l, id).is_some() {
                    ps.insert(id);
                }
            }
        }
    }

    // RSTP-tjänsten på en orörd switch startas om när dess argument ändras
    // (portkostnad eller portprioritet). Portar som kommer och går hittar den
    // själv.
    let rstp: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id) && rstpd::applies(n))
        .filter(|n| {
            old.node(n.id).is_some_and(|o| {
                rstpd::config(&bond::logical(old), o) != rstpd::config(&bond::logical(new), n)
            })
        })
        .map(|n| n.id)
        .collect();

    // SRv6 på en orörd nod läggs om när kommandona ändras eller en av dess
    // kablar byggs om (då försvinner rutterna genom gränssnittet).
    let srv6_changed: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id))
        .filter_map(|n| Some((old.node(n.id)?, n)))
        .filter(|(o, n)| {
            let any = crate::srv6::of(o).is_some() || crate::srv6::of(n).is_some();
            let recabled = || {
                old.links_of(o.id)
                    .chain(new.links_of(n.id))
                    .any(|l| dl.contains(&l.id))
            };
            any && (crate::srv6::plan_argv(old, o) != crate::srv6::plan_argv(new, n) || recabled())
        })
        .map(|(_, n)| n.id)
        .collect();

    // Prefixdelegeringen på en orörd nod startas om när den ändras. Ändras en
    // leverantör begär kunderna om sitt prefix.
    let pd_state = |t: &Topology, n: &Node| {
        let server =
            n.ns.pd_server
                .as_ref()
                .map(|s| (s.clone(), pd::address6(t, n, &s.iface)));
        (server, n.ns.pd_client.clone())
    };
    let pd_changed: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id))
        .filter_map(|n| Some((old.node(n.id)?, n)))
        .filter(|(o, n)| {
            let any = o.ns.pd_server.is_some()
                || o.ns.pd_client.is_some()
                || n.ns.pd_server.is_some()
                || n.ns.pd_client.is_some();
            let recabled = || {
                old.links_of(o.id)
                    .chain(new.links_of(n.id))
                    .any(|l| dl.contains(&l.id))
            };
            any && (pd_state(old, o) != pd_state(new, n) || recabled())
        })
        .map(|(_, n)| n.id)
        .collect();
    let server_changed = new
        .nodes
        .iter()
        .any(|n| n.ns.pd_server.is_some() && (pd_changed.contains(&n.id) || dn.contains(&n.id)));
    let pd_kick: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| server_changed && pd::client_of(n).is_some())
        .filter(|n| !dn.contains(&n.id) && !pd_changed.contains(&n.id))
        .map(|n| n.id)
        .collect();

    // lldpd på en orörd nod startas om när dess portar ändras.
    let lldp: HashSet<NodeId> = new
        .nodes
        .iter()
        .chain(old.nodes.iter())
        .filter(|n| !dn.contains(&n.id))
        .filter_map(|n| Some((old.node(n.id)?, new.node(n.id)?)))
        .filter(|(o, n)| lldp::config(old, o) != lldp::config(new, n))
        .map(|(_, n)| n.id)
        .collect();

    // Loggkällorna till SIEM startas om när de ändras, när DHCP-servern har
    // startats om och när SIEM:ets namnrymd byggts om.
    let siem_rebuilt = crate::siem::servers(new).iter().any(|s| dn.contains(&s.0));
    let siem: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id))
        .filter_map(|n| Some((old.node(n.id)?, n)))
        .filter(|(o, n)| {
            let (a, b) = (crate::siem::setup(old, o), crate::siem::setup(new, n));
            a != b
                || (b.is_some()
                    && (dhcp_changed.contains(&n.id) || (n.kind == NodeKind::Switch && siem_rebuilt)))
        })
        .map(|(_, n)| n.id)
        .collect();
    let fw: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id) && n.creates_netns())
        .filter_map(|n| Some((old.node(n.id)?, n)))
        .filter(|(o, n)| {
            crate::siem::logs_packets(old, o) != crate::siem::logs_packets(new, n)
                && !crate::firewall::table(n).is_empty()
        })
        .map(|(_, n)| n.id)
        .collect();

    // SSH-reläet startas och stoppas när det ska lyssna på något annat.
    let ssh: HashSet<NodeId> = {
        let relays = |t: &Topology| -> std::collections::HashMap<NodeId, Vec<String>> {
            crate::ssh::setups(t, opts.tap_owner_uid)
                .into_iter()
                .map(|s| (s.node, s.start))
                .collect()
        };
        let (a, b) = (relays(old), relays(new));
        new.nodes
            .iter()
            .filter(|n| !dn.contains(&n.id) && old.node(n.id).is_some())
            .filter(|n| a.get(&n.id) != b.get(&n.id))
            .map(|n| n.id)
            .collect()
    };
    // Reläet till AAA-servrarna för sig: port 22 ska inte tappas.
    let aaa: HashSet<NodeId> = {
        let relays = |t: &Topology| -> std::collections::HashMap<NodeId, Vec<String>> {
            crate::ssh::aaa_setups(t, opts.tap_owner_uid)
                .into_iter()
                .map(|s| (s.node, s.start))
                .collect()
        };
        let (a, b) = (relays(old), relays(new));
        new.nodes
            .iter()
            .filter(|n| !dn.contains(&n.id) && old.node(n.id).is_some())
            .filter(|n| a.get(&n.id) != b.get(&n.id))
            .map(|n| n.id)
            .collect()
    };

    // Flödesexporten startas om när den, insamlaren eller kablarna ändras.
    let flow: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id))
        .filter_map(|n| Some((old.node(n.id)?, n)))
        .filter(|(o, n)| {
            let rebuilt = |x: &Node| x.flow_export.as_ref().is_some_and(|f| dn.contains(&f.collector));
            crate::flode::setup(old, o) != crate::flode::setup(new, n)
                || (crate::flode::setup(new, n).is_some()
                    && (rebuilt(n)
                        || old
                            .links
                            .iter()
                            .chain(new.links.iter())
                            .any(|l| dl.contains(&l.id) && l.ends_for(n.id).is_some())))
        })
        .map(|(_, n)| n.id)
        .collect();

    // Exportörerna startas om när det de mäter ändras.
    let metrics: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id))
        .filter_map(|n| Some((old.node(n.id)?, n)))
        .filter(|(o, n)| {
            let new_setup = crate::matvarden::exporter_setup(new, n);
            crate::matvarden::exporter_setup(old, o) != new_setup
                || (new_setup.is_some()
                    && old
                        .links
                        .iter()
                        .chain(new.links.iter())
                        .any(|l| dl.contains(&l.id) && l.ends_for(n.id).is_some()))
        })
        .map(|(_, n)| n.id)
        .collect();
    // Målen och reglerna skrivs om när de ändras, utan omstart.
    let metrics_files: HashSet<NodeId> = matvarden::servers(new)
        .into_iter()
        .filter(|(id, index)| {
            let files = |t: &Topology| t.node(*id).map(|n| matvarden::files_argv(t, n, *index));
            old.node(*id).is_none_or(|o| {
                o.ns.services
                    .get(*index)
                    .is_none_or(|s| !matvarden::is_prometheus(s))
            }) || files(old) != files(new)
        })
        .map(|(id, _)| id)
        .collect();

    // Orörda L3-noder med ändrad länk: rutter (och värdens tunnlar) läggs om.
    let mut route = HashSet::new();
    // Porten kan stängas medan nycklarna byts, och då försvinner rutterna.
    for l in new.links.iter().filter(|l| rekeyed.contains(&l.id)) {
        for id in [l.a.node, l.b.node] {
            if new.node(id).is_some_and(|n| n.creates_netns()) && !dn.contains(&id) {
                route.insert(id);
            }
        }
    }
    let mut vx = HashSet::new();
    for l in old
        .links
        .iter()
        .chain(new.links.iter())
        .filter(|l| dl.contains(&l.id))
    {
        for id in [l.a.node, l.b.node] {
            let Some(n) = new.node(id) else { continue };
            if dn.contains(&id) {
                continue;
            }
            if n.creates_netns() {
                route.insert(id);
                // Kabeln byts: DHCP-processerna på den hänger annars kvar på det gamla kortet.
                dhcp_changed.insert(id);
                // Tjänsternas startsida visar adressen, så den skrivs om.
                svc_changed.insert(id);
                // keepalived följer inte med när kortet byts, och inte pppd.
                vrrp_changed.insert(id);
                // Macvlan-gränssnitten försvinner med kortet.
                hsrp_changed.insert(id);
                // Uttaget hör till kortet.
                eigrp_changed.insert(id);
                pppoe_changed.insert(id);
            }
            if n.kind == NodeKind::Host && !n.ns.vxlans.is_empty() {
                vx.insert(id);
            }
            // En OVS-port som byggs om kan få ett nytt portnummer, och då
            // pekar de gamla flödena fel. Skriv därför om port security-
            // flödena när en kabel till switchen byts.
            if n.kind == NodeKind::OvsSwitch && !portsecurity::secured_ports(new, n).is_empty() {
                ps.insert(id);
            }
        }
    }
    // En VPN-gateway får nya nycklar när den byggs om, och då måste båda
    // sidorna av tunneln skrivas om med de nya nycklarna. Annars pekar den ena
    // sidans konfiguration på en nyckel som den andra inte längre har.
    // WireGuard och OpenVPN har var sin nyckel, så bara samma motor skrivs om.
    let has_wireguard = |n: &Node| n.ns.services.iter().any(vpn::is_wireguard);
    let has_openvpn = |n: &Node| n.ns.services.iter().any(vpn::is_openvpn);
    let has_ipsec = |n: &Node| n.ns.services.iter().any(ipsec::is_ipsec);
    // `touched` säger om en ändrad nod har en VPN-gateway av det slaget.
    let touched = |ids: &HashSet<NodeId>, key: &dyn Fn(&Node) -> bool| {
        ids.iter()
            .any(|id| old.node(*id).is_some_and(key) || new.node(*id).is_some_and(key))
    };
    let wireguard_touched = touched(&dn, &has_wireguard) || touched(&svc_changed, &has_wireguard);
    let openvpn_touched = touched(&dn, &has_openvpn) || touched(&svc_changed, &has_openvpn);
    let ipsec_touched = touched(&dn, &has_ipsec) || touched(&svc_changed, &has_ipsec);
    if wireguard_touched {
        for n in &new.nodes {
            if n.ns.services.iter().any(vpn::is_wireguard) {
                svc_changed.insert(n.id);
            }
        }
    }
    if openvpn_touched {
        for n in &new.nodes {
            if n.ns.services.iter().any(vpn::is_openvpn) {
                svc_changed.insert(n.id);
            }
        }
    }
    // IPsec delar en förhandsdelad nyckel och trafikväljare mellan sidorna.
    if ipsec_touched {
        for n in &new.nodes {
            if n.ns.services.iter().any(ipsec::is_ipsec) {
                svc_changed.insert(n.id);
            }
        }
    }

    // RADIUS-servern för ett Enterprise-nät skrivs om när accesspunkterna som
    // får fråga den ändras.
    if wifi_enterprise::involved(old) || wifi_enterprise::involved(new) {
        let files = |t: &Topology, id: NodeId| {
            let n = t.node(id)?;
            let i = n.ns.services.iter().position(radius::is_radius)?;
            Some(radius::files(t, n, i))
        };
        for n in &new.nodes {
            let before = files(old, n.id);
            if before.is_some() && before != files(new, n.id) {
                svc_changed.insert(n.id);
            }
        }
    }

    // HTTPS: CA:ns nyckel sparas inte, så alla certifikat utfärdas om när ett
    // av dem ska bytas, och datorerna får det nya CA-certifikatet.
    let has_https = |n: &Node| {
        n.ns.services.iter().any(webcert::enabled)
            || wifi_enterprise::is_server_node(old, n.id)
            || wifi_enterprise::is_server_node(new, n.id)
    };
    if (webcert::used(old) || webcert::used(new))
        && (webcert::signature(old) != webcert::signature(new)
            || touched(&dn, &has_https)
            || touched(&svc_changed, &has_https)
            || ipsec_touched)
    {
        for n in old.nodes.iter().chain(&new.nodes) {
            if has_https(n) || n.ns.services.iter().any(ipsec::is_ipsec) || webcert::trusts(n) {
                svc_changed.insert(n.id);
            }
        }
    }

    // DNSSEC: nycklarna sparas inte, så alla signerande och validerande
    // servrar byggs om när en av dem ändras.
    let has_dnssec = |n: &Node| dnssec::involved(n);
    if dnssec::signature(old) != dnssec::signature(new)
        || touched(&dn, &has_dnssec)
        || touched(&svc_changed, &has_dnssec)
    {
        for n in old.nodes.iter().chain(&new.nodes) {
            if dnssec::involved(n) {
                svc_changed.insert(n.id);
            }
        }
    }

    // E-postservrarna känner till varandras domäner och adresser.
    if mail::lab(old) != mail::lab(new) {
        for n in &new.nodes {
            if n.ns.services.iter().any(mail::is_mail) {
                svc_changed.insert(n.id);
            }
        }
    }

    // FRR startas bara om när konfigurationen ändras (även av nya adresser,
    // som kan ge ett annat router-id). Gränssnitt som kommer och går sköter
    // demonerna själva.
    let frr_changed: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id))
        .filter(|n| {
            old.node(n.id)
                .is_some_and(|o| frr::configs(old, o) != frr::configs(new, n))
        })
        .map(|n| n.id)
        .collect();

    // 802.1X byggs om när något i det ändrats eller när en av dess kablar
    // eller noder byggs om.
    let involved = |t: &Topology, id: NodeId| t.node(id).is_some_and(|n| dot1x::involved(t, n));
    let dot1x_changed = dot1x::signature(old) != dot1x::signature(new)
        || dn.iter().any(|id| involved(old, *id) || involved(new, *id))
        || [old, new].iter().any(|t| {
            t.links
                .iter()
                .filter(|l| dl.contains(&l.id))
                .any(|l| [l.a.node, l.b.node].iter().any(|id| involved(t, *id)))
        });

    // MLAG-filtren och vakterna byggs om när något i dem ändrats eller när en
    // av switcharna eller deras kablar byggs om.
    let in_mlag = |t: &Topology, id: NodeId| mlag::watchers(t).iter().any(|w| w.id == id);
    let mlag_changed = mlag::signature(old) != mlag::signature(new)
        || dn.iter().any(|id| in_mlag(old, *id) || in_mlag(new, *id))
        || [old, new].iter().any(|t| {
            t.links
                .iter()
                .filter(|l| dl.contains(&l.id))
                .any(|l| in_mlag(t, l.a.node) || in_mlag(t, l.b.node))
        });

    // Speglingen byggs om när sessionerna ändras, när en kabel till switchen
    // byts, eller när 802.1X (som delar köerna) byggs om.
    let mut mirrored: HashSet<NodeId> = HashSet::new();
    for n in old.nodes.iter().chain(new.nodes.iter()) {
        let sw = |t: &Topology| t.node(n.id).map(|n| span::signature(t, n));
        let has = |t: &Topology| t.node(n.id).is_some_and(|n| !n.switch.mirrors.is_empty());
        if !(has(old) || has(new)) {
            continue;
        }
        let shares = dot1x_changed
            && [old, new]
                .iter()
                .any(|t| t.node(n.id).is_some_and(|n| !dot1x::ports(t, n).is_empty()));
        let cables = [old, new].iter().any(|t| {
            t.links_of(n.id).any(|l| dl.contains(&l.id))
                || t.node(n.id)
                    .is_some_and(|n| span::taps(t, n).iter().any(|x| dn.contains(&x.0)))
        });
        if sw(old) != sw(new) || shares || cables || dn.contains(&n.id) {
            mirrored.insert(n.id);
        }
    }

    // Snoopingen byggs om när det som byggs ändras, eller när en kabel till
    // switchen byts. Klienter bakom en port som blir obetrodd begär en ny
    // adress, så att tjänsten ser svaret.
    let mut snooped: HashSet<NodeId> = HashSet::new();
    for n in old.nodes.iter().chain(new.nodes.iter()) {
        let has = |t: &Topology| t.node(n.id).is_some_and(snoop::applies);
        if !(has(old) || has(new)) {
            continue;
        }
        let sig = |t: &Topology| t.node(n.id).map(|n| snoop::signature(t, n));
        let cables = [old, new]
            .iter()
            .any(|t| t.links_of(n.id).any(|l| dl.contains(&l.id)));
        if sig(old) == sig(new) && !cables && !dn.contains(&n.id) {
            continue;
        }
        snooped.insert(n.id);
        let ports = |t: &Topology| t.node(n.id).map(|n| snoop::ports(t, n));
        if ports(old) != ports(new) {
            dhcp_changed.extend(
                snoop::clients(new, n.id)
                    .into_iter()
                    .filter(|id| !dn.contains(id)),
            );
        }
    }

    // Listorna, eller adresserna de räknar med, har ändrats på en orörd nod.
    for n in new.nodes.iter().filter(|n| !dn.contains(&n.id)) {
        if let Some(o) = old.node(n.id)
            && (crate::acl::script(old, o) != crate::acl::script(new, n)
                || (o.ns.nat_list.is_empty() != n.ns.nat_list.is_empty())
                || (!n.ns.nat_list.is_empty() && crate::nat::table(o) != crate::nat::table(n)))
        {
            acl_changed.insert(n.id);
        }
    }

    // SD-WAN byggs om i sin helhet när nätet, en medlem eller en av dess
    // kablar ändras: nycklarna är nya varje gång.
    let sdwan_changed = {
        let (a, b) = (sdwan::build(old), sdwan::build(new));
        let member =
            |n: &Option<sdwan::Built>, id: NodeId| n.as_ref().is_some_and(|n| n.office_of(id).is_some());
        let either = |id: NodeId| member(&a, id) || member(&b, id);
        a != b
            || dn.iter().any(|&id| either(id))
            || old
                .links
                .iter()
                .chain(&new.links)
                .filter(|l| dl.contains(&l.id))
                .any(|l| either(l.a.node) || either(l.b.node))
    };
    // Åtkomstgatewayer vars filer ändrats men som inte startas om: policyn
    // läses om. Skydden på backends skrivs om när de ändrats.
    let zt_policy: HashSet<NodeId> = zerotrust::gateways(new)
        .into_iter()
        .filter(|(n, _)| !dn.contains(&n.id) && !svc_changed.contains(&n.id))
        .filter(|(n, i)| {
            old.node(n.id).is_some_and(|o| {
                o.ns.services.get(*i).is_some_and(zerotrust::is_gateway)
                    && zerotrust::setup_argv(old, o, *i) != zerotrust::setup_argv(new, n, *i)
            })
        })
        .map(|(n, _)| n.id)
        .collect();
    // Gästportalen startas om när dess inställningar, regler eller kort
    // ändras. De inloggade ligger kvar i kärnan, utom där sättet att logga in
    // har bytts.
    let portal: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id))
        .filter_map(|n| Some((old.node(n.id)?, n)))
        .filter(|(o, n)| {
            crate::gastportal::signature(old, o) != crate::gastportal::signature(new, n)
                || (crate::gastportal::enabled(n)
                    && old
                        .links
                        .iter()
                        .chain(new.links.iter())
                        .any(|l| dl.contains(&l.id) && l.ends_for(n.id).is_some()))
        })
        .map(|(_, n)| n.id)
        .collect();
    // En ny domän (annat namn, annan domänkontrollant eller adress) gör att
    // filservrarna i den måste gå med igen.
    if ad::identities(old) != ad::identities(new) {
        svc_changed.extend(
            new.nodes
                .iter()
                .filter(|n| old.node(n.id).is_some() && !dn.contains(&n.id))
                .filter(|n| n.ns.services.iter().any(ad::is_member))
                .map(|n| n.id),
        );
    }
    // Domänkontrollanten lägger in medlemmarnas namn i sin DNS när den startar.
    for d in ad::domains(new) {
        if !dn.contains(&d.node.id)
            && old.node(d.node.id).is_some()
            && ad::dns_hosts(old, &d.realm) != ad::dns_hosts(new, &d.realm)
        {
            svc_changed.insert(d.node.id);
        }
    }
    let flush: Vec<(NodeId, String)> = new
        .nodes
        .iter()
        .filter(|n| portal.contains(&n.id))
        .filter_map(|n| Some((n, old.node(n.id)?)))
        .flat_map(|(n, o)| crate::gastportal::flushed(o, n).into_iter().map(|i| (n.id, i)))
        .collect();
    let zt_protect: HashSet<NodeId> = new
        .nodes
        .iter()
        .filter(|n| !dn.contains(&n.id) && old.node(n.id).is_some())
        .filter(|n| zerotrust::protect_argv(old, n.id) != zerotrust::protect_argv(new, n.id))
        .map(|n| n.id)
        .collect();

    let untouched = || {
        new.nodes
            .iter()
            .filter(|n| !dn.contains(&n.id) && old.node(n.id).is_some())
    };
    // Vidarebefordraren läser om ingenting: en ny server eller CA startar om den.
    let new_ca = webcert::used(old) && webcert::signature(old) != webcert::signature(new);
    let dns_fwd: HashSet<NodeId> = untouched()
        .filter(|n| {
            let old_argv = old.node(n.id).and_then(|o| crate::kryptdns::start_argv(old, o));
            old_argv != crate::kryptdns::start_argv(new, n) || (new_ca && crate::kryptdns::forwards(n))
        })
        .map(|n| n.id)
        .collect();
    let dns_policy: HashSet<NodeId> = untouched()
        .filter(|n| {
            old.node(n.id)
                .is_some_and(|o| crate::kryptdns::policy_argv(old, o) != crate::kryptdns::policy_argv(new, n))
        })
        .map(|n| n.id)
        .collect();

    let mut down = teardown_sel(
        old,
        &Sel {
            nodes: Some(dn.clone()),
            links: Some(dl.clone()),
            route: HashSet::new(),
            vx: vx.clone(),
            dhcp: dhcp_changed.clone(),
            svc: svc_changed.clone(),
            ps: ps.clone(),
            frr: frr_changed.clone(),
            rstp: rstp.clone(),
            lldp: lldp.clone(),
            flow: flow.clone(),
            zt_policy: zt_policy.clone(),
            zt_protect: zt_protect.clone(),
            dns_fwd: dns_fwd.clone(),
            dns_policy: dns_policy.clone(),
            siem: siem.clone(),
            fw: fw.clone(),
            metrics: metrics.clone(),
            metrics_files: metrics_files.clone(),
            ssh: ssh.clone(),
            aaa: aaa.clone(),
            dot1x: dot1x_changed,
            mlag: mlag_changed,
            snoop: Some(snooped.clone()),
            span: Some(mirrored.clone()),
            vrrp: vrrp_changed.clone(),
            hsrp: hsrp_changed.clone(),
            eigrp: eigrp_changed.clone(),
            pppoe: pppoe_changed.clone(),
            srv6: srv6_changed.clone(),
            pd: pd_changed.clone(),
            pdkick: pd_kick.clone(),
            acl: acl_changed.clone(),
            macsec: rekeyed.clone(),
            wifi: wifi_changed,
            sdwan: sdwan_changed,
            portal: portal.clone(),
            flush: Vec::new(),
            apps: HashSet::new(),
            apps_prune: HashSet::new(),
        },
    );
    // Spärren tas inte bort för en switch som fortsätter ha 802.1X-portar:
    // byggets regelverk ersätter den i ett svep, så porten är aldrig öppen.
    // Spärrflödet ligger kvar på en port vars kabel inte byggs om.
    let mut kept: Vec<Vec<String>> = Vec::new();
    for n in &new.nodes {
        let ports = dot1x::ports(new, n);
        if ports.is_empty() {
            continue;
        }
        kept.push(cmd(&["nft", &format!("delete table {}", dot1x::table_spec(n))]).argv);
        if n.kind != NodeKind::OvsSwitch {
            continue;
        }
        let guarded: HashSet<String> = dot1x::port_devices(new, n)
            .into_iter()
            .flat_map(|p| p.devs)
            .collect();
        for l in new.links_of(n.id).filter(|l| !dl.contains(&l.id)) {
            let port = l.ends_for(n.id).and_then(|(me, peer)| new.placement(me, peer));
            if let Some(p) = port.filter(|p| guarded.contains(&p.ifname)) {
                let filter = dot1x::drop_flow_filter(&p.ifname);
                kept.push(cmd(&["ovs-ofctl", "del-flows", &n.name, &filter]).argv);
            }
        }
    }
    // Snoopingen på en switch som behåller den ersätts av bygget: tabellen i
    // ett svep, och tjänsten startas om med sina bindningar kvar.
    for n in new
        .nodes
        .iter()
        .filter(|n| snoop::applies(n) && !dn.contains(&n.id))
    {
        // Utan DHCP snooping ska tjänsten stoppas.
        if snoop::guard(n).ipv4 {
            kept.push(snoop::stop_argv(n.id));
        }
        kept.push(cmd(&["nft", &format!("delete table bridge {}", snoop::table_name(n.id))]).argv);
    }
    for s in &mut down.steps {
        s.cmds.retain(|c| !kept.contains(&c.argv));
    }
    let up = build_sel(
        new,
        opts,
        &Sel {
            nodes: Some(dn.clone()),
            links: Some(dl.clone()),
            route: route.clone(),
            vx: vx.clone(),
            dhcp: dhcp_changed.clone(),
            svc: svc_changed.clone(),
            ps: ps.clone(),
            frr: frr_changed.clone(),
            rstp: rstp.clone(),
            lldp: lldp.clone(),
            flow: flow.clone(),
            zt_policy: zt_policy.clone(),
            zt_protect: zt_protect.clone(),
            dns_fwd: dns_fwd.clone(),
            dns_policy: dns_policy.clone(),
            siem: siem.clone(),
            fw: fw.clone(),
            metrics: metrics.clone(),
            metrics_files: metrics_files.clone(),
            ssh: ssh.clone(),
            aaa: aaa.clone(),
            dot1x: dot1x_changed,
            mlag: mlag_changed,
            snoop: Some(snooped.clone()),
            span: Some(mirrored.clone()),
            vrrp: vrrp_changed.clone(),
            hsrp: hsrp_changed.clone(),
            eigrp: eigrp_changed.clone(),
            pppoe: pppoe_changed.clone(),
            srv6: srv6_changed.clone(),
            pd: pd_changed.clone(),
            pdkick: pd_kick.clone(),
            acl: acl_changed.clone(),
            macsec: rekeyed.clone(),
            wifi: wifi_changed,
            sdwan: sdwan_changed,
            portal: portal.clone(),
            flush,
            apps: apps_changed,
            apps_prune: k8s_extras(old),
        },
    );
    // RPKI-servrar vars ROA:er ändrats får den nya filen. Startas tjänsten
    // ändå om skrivs filen av bygget.
    let new_roas = |t: &Topology| {
        let cmds = roas_changed
            .iter()
            .filter(|id| !svc_changed.contains(id) && !dn.contains(id) && t.is_here(**id))
            .filter_map(|id| t.node(*id))
            .flat_map(|n| {
                (0..n.ns.services.len())
                    .filter(|i| crate::rpki::is_server(&n.ns.services[*i]))
                    .map(|i| cmd_v(crate::rpki::setup_argv(n, i)))
            })
            .collect();
        step("RPKI: nya ROA:er", cmds)
    };
    let (up_roas, restore_roas) = (new_roas(new), new_roas(old));
    // En ombyggd kabel får nya MAC-adresser. De orörda enheterna minns de gamla i
    // upp till en minut, så deras ARP-tabeller töms.
    let rebuilt = dl
        .iter()
        .any(|id| old.link(*id).is_some() && new.link(*id).is_some());
    let stale_neighbours: Vec<Cmd> = new
        .nodes
        .iter()
        .filter(|n| rebuilt && n.creates_netns() && !dn.contains(&n.id) && new.is_here(n.id))
        .map(|n| ign(in_ns(Some(&n.name), &["ip", "neigh", "flush", "all"])))
        .collect();
    let changes = if opts.no_netem {
        Vec::new()
    } else {
        netem_changes(old, new, &dl)
    };
    let (queues, old_queues) = qos_changes(old, new, opts, &dl);
    // Det gamla tillståndet för samma delar, om uppbyggnaden misslyckas.
    let restored = dn.clone();
    let mut restore = build_sel(
        old,
        opts,
        &Sel {
            nodes: Some(dn),
            links: Some(dl),
            route,
            vx,
            dhcp: dhcp_changed,
            svc: svc_changed,
            ps: ps.clone(),
            frr: frr_changed,
            rstp,
            lldp,
            flow,
            zt_policy,
            zt_protect,
            dns_fwd,
            dns_policy,
            siem,
            fw,
            metrics,
            metrics_files,
            ssh,
            aaa,
            dot1x: dot1x_changed,
            mlag: mlag_changed,
            snoop: Some(snooped),
            span: Some(mirrored),
            vrrp: vrrp_changed,
            hsrp: hsrp_changed,
            eigrp: eigrp_changed,
            pppoe: pppoe_changed,
            srv6: srv6_changed,
            pd: pd_changed,
            pdkick: pd_kick,
            acl: acl_changed,
            macsec: rekeyed,
            wifi: wifi_changed,
            sdwan: sdwan_changed,
            portal,
            flush: Vec::new(),
            apps: k8s::cluster_names(old).into_iter().collect(),
            apps_prune: k8s_extras(new),
        },
    )
    .steps;
    for st in &mut restore {
        for c in &mut st.cmds {
            c.ignore_error = true;
        }
    }
    rerouted.retain(|id| !restored.contains(id));
    let routes = step("Statiska rutter", route_changes(old, new, &rerouted));
    let mut old_routes = route_changes(new, old, &rerouted);
    for c in &mut old_routes {
        c.ignore_error = true;
    }
    let mut steps = down.steps;
    steps.extend(step("Kubernetes: glöm noder", forget));
    steps.extend(up.steps);
    steps.extend(routes);
    steps.extend(up_roas);
    steps.extend(step("ARP-tabeller", stale_neighbours));
    // Före rivningen: saknas något har ingenting ändrats.
    wifi_preflight(&mut steps);
    restore.extend(restore_roas);
    restore.extend(step("Statiska rutter", old_routes));
    restore.extend(step(QOS_STEP, old_queues));
    let mut p = Plan { steps, restore };
    crate::annotate::annotate(&mut p, &[old, new], opts.mark.as_deref());
    // Läggs till efter märkningen: ångra-kommandot kräver det gamla värdet.
    p.steps.extend(step(NETEM_STEP, changes));
    p.steps.extend(step(QOS_STEP, queues));
    p
}

/// Tjänsterna utan RPKI-servrarnas ROA:er, som byts utan omstart.
fn without_roas(services: &[crate::model::Service]) -> Vec<crate::model::Service> {
    services
        .iter()
        .map(|s| {
            let mut s = s.clone();
            s.roas.clear();
            s
        })
        .collect()
}

/// Kubernetes vid en ändring. Noder vars start ändrats läggs i `dn`, och byggs
/// servern om byggs hela klustret om. Ger klustren vars appar ska skrivas om och
/// kommandona som glömmer borttagna eller ombyggda agenter.
fn k8s_diff(old: &Topology, new: &Topology, dn: &mut HashSet<NodeId>) -> (HashSet<String>, Vec<Cmd>) {
    let (old_t, new_t) = (bond::logical(old), bond::logical(new));
    let mut apps = HashSet::new();
    let mut forget = Vec::new();
    for name in k8s::cluster_names(&new_t) {
        for n in k8s::members(&new_t, &name) {
            let before = old_t.node(n.id).and_then(|o| k8s::run_spec(&old_t, o, None));
            let mut after = k8s::run_spec(&new_t, n, None);
            // Policykontrollen och lagringen får vara kvar när inget längre
            // använder dem: klustret byggs bara om när de ska slås på.
            if let (Some(b), Some(a)) = (&before, &mut after) {
                a.policy |= b.policy;
                a.storage |= b.storage;
            }
            if before != after {
                dn.insert(n.id);
            }
        }
        let Some(server) = k8s::server(&new_t, &name) else {
            continue;
        };
        if k8s_rebuild(&old_t, &new_t, &name, dn) {
            dn.extend(k8s::members(&new_t, &name).map(|n| n.id));
            continue;
        }
        let (a, b) = (k8s::cluster(&old_t, &name), k8s::cluster(&new_t, &name));
        let gone: Vec<String> = k8s::members(&old_t, &name)
            .filter(|n| dn.contains(&n.id) || new_t.node(n.id).is_none_or(|x| k8s::of(x) != k8s::of(n)))
            .map(|n| k8s::node_name(&n.name))
            .collect();
        let added = k8s::members(&new_t, &name).any(|n| dn.contains(&n.id));
        if !gone.is_empty() {
            forget.push(ign(cmd_v(k8s::forget_argv(
                server.container.engine,
                server.container_name(),
                &gone,
            ))));
        }
        if added || !gone.is_empty() || k8s::manifest(&a) != k8s::manifest(&b) {
            apps.insert(name);
        }
    }
    (apps, forget)
}

/// Klustren med Ingress, regler eller volymer.
fn k8s_extras(t: &Topology) -> HashSet<String> {
    k8s::cluster_names(t)
        .into_iter()
        .filter(|n| k8s::cluster(t, n).has_extras())
        .collect()
}

/// Måste hela klustret byggas om? Ja när en server som redan finns ändras, och
/// när en ny server ska starta med andra inställningar än de gamla har (k3s
/// kräver att alla servrar har samma).
fn k8s_rebuild(old: &Topology, new: &Topology, name: &str, dn: &HashSet<NodeId>) -> bool {
    let was_server = |id: NodeId| k8s::servers(old, name).any(|n| n.id == id);
    let changed = k8s::servers(new, name).any(|n| was_server(n.id) && dn.contains(&n.id));
    let flags = |t: &Topology| k8s::cluster(t, name);
    let joined = k8s::servers(new, name).any(|n| !was_server(n.id));
    let differs = flags(old).has_policy() != flags(new).has_policy()
        || flags(old).has_volume() != flags(new).has_volume();
    changed || (joined && (differs || k8s::servers(old, name).next().is_none()))
}

/// Kommandona som river allt `build_plan` skapade. Alla har `ignore_error`.
pub fn teardown_plan(t: &Topology) -> Plan {
    if t.here.is_none() && crate::machines::used(t) {
        return crate::machines::teardown_plan(t);
    }
    let t = &*voip::effective(t);
    let mut p = teardown_sel(t, &Sel::all());
    crate::annotate::annotate(&mut p, &[t], None);
    p
}

fn teardown_sel(phys: &Topology, sel: &Sel) -> Plan {
    let sel = &sel.here(phys);
    let mut steps = Vec::new();
    let logical = bond::logical(phys);
    let t: &Topology = &logical;
    let dirty = |id: NodeId| sel.node(id);

    // Bondens vakter först: de skriver i bonden.
    let c = bondwatch::watches(phys)
        .iter()
        .filter(|w| sel.link(w.id))
        .map(|w| ign(cmd_v(bondwatch::stop_argv(w.id))))
        .collect();
    steps.extend(step("Vakt för aktiv/reserv", c));

    // Speglingen först, medan köerna och portarna finns kvar.
    steps.extend(step("Portspegling", span_down(phys, sel)));

    // MACsec-programmen medan kablarna och namnrymderna finns.
    steps.extend(step("MACsec", macsec_down(phys, sel)));

    // MLAG-vakterna innan något annat försvinner.
    if sel.mlag {
        steps.extend(step("MLAG (två switchar)", mlag_stop(phys)));
    }

    // Det trådlösa: programmen stoppas och korten tas bort.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|_| sel.wifi) {
        let Some(cfg) = wifi::ap(n) else { continue };
        let ns = Some(n.name.as_str());
        for s in wifi::stations(phys, n.id) {
            c.push(ign(cmd_v(wifi::stop_argv(&s.node.name))));
            c.push(ign(in_ns_v(
                s.node.netns(),
                wifi::radio_argv("del", &s.node.name),
            )));
            c.push(ign(cmd(&["rm", "-rf", &wifi::node_dir(&s.node.name)])));
        }
        c.push(ign(cmd_v(wifi::stop_argv(&n.name))));
        c.push(ign(in_ns_v(ns, wifi::radio_argv("del", &n.name))));
        c.push(ign(cmd(&["rm", "-rf", &wifi::node_dir(&n.name)])));
        if let Some(r) = wifi_enterprise::config(cfg).filter(|_| wifi_enterprise::needed(cfg) && !dirty(n.id))
        {
            let address = format!("{}/{}", r.address.0, r.address.1);
            let br = n.ns.bridge_name();
            c.push(ign(in_ns(ns, &["ip", "addr", "del", &address, "dev", br])));
        }
        for vid in wifi_enterprise::vlans(t, cfg)
            .into_iter()
            .filter(|_| !dirty(n.id))
        {
            for l in phys.links_of(n.id).filter(|l| !l.is_radio()) {
                let port = l.ends_for(n.id).and_then(|(me, peer)| phys.placement(me, peer));
                if let Some(p) = port {
                    let sub = format!("{}.{vid}", p.ifname);
                    c.push(ign(in_ns(ns, &["ip", "link", "del", &sub])));
                }
            }
            c.push(ign(in_ns(ns, &["ip", "link", "del", &cfg.vlan_bridge(vid)])));
        }
    }
    if !c.is_empty() {
        c.push(ign(cmd(&["rm", "-rf", wifi::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("Trådlöst nät", c));

    // 802.1X först: datorerna loggar ut och portarna öppnas inte förrän allt
    // annat rivs eller byggs om.
    if sel.dot1x {
        steps.extend(step("802.1X", dot1x_down(phys)));
    }

    // lldpd stoppas medan namnrymderna finns.
    let c = phys
        .nodes
        .iter()
        .filter(|n| lldp::applies(n) && (dirty(n.id) || sel.lldp.contains(&n.id)))
        .map(|n| ign(cmd_v(lldp::stop_argv(n.id))))
        .collect();
    steps.extend(step("LLDP", c));

    // RSTP-tjänsten stoppas före bryggan. Spärren tas bort först efter den,
    // så att portarna inte hinner bli en loop (se nedan).
    let c = t
        .nodes
        .iter()
        .filter(|n| rstpd::applies(n) && (dirty(n.id) || sel.rstp.contains(&n.id)))
        .map(|n| ign(cmd_v(rstpd::stop_argv(n.id))))
        .collect();
    steps.extend(step("Rapid spanning tree", c));

    // Prefixdelegeringens processer.
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| t.is_here(n.id)) {
        let gone = dirty(n.id) || sel.pd.contains(&n.id);
        if let Some(p) = pd::client_of(n) {
            if gone {
                c.push(ign(cmd_v(pd::client_stop_argv(&n.name, p))));
            } else if sel.pdkick.contains(&n.id) {
                c.push(ign(cmd_v(pd::kick_argv(&n.name, p))));
            }
        }
        if pd::server_of(n).is_some() && gone {
            c.push(ign(in_ns_v(Some(&n.name), pd::server_stop_argv(&n.name))));
        }
        // Mappen tas bara bort med enheten: Keas lån överlever en omstart.
        if (pd::client_of(n).is_some() || pd::server_of(n).is_some()) && dirty(n.id) {
            c.push(ign(cmd(&["rm", "-rf", &pd::dir(&n.name)])));
        }
    }
    steps.extend(step(PD_STEP, c));

    // DHCP-processerna först: de överlever annars att namnrymden tas bort.
    let client = dhcp::installed_client().unwrap_or(dhcp::Client::Dhclient);
    let mut c = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut tftp: Vec<String> = Vec::new();
    let (mut any, mut all) = (false, true);
    for n in t.nodes.iter().filter(|n| has_dhcp(t, n) && t.is_here(n.id)) {
        any = true;
        if !(dirty(n.id) || sel.dhcp.contains(&n.id)) {
            all = false;
            continue;
        }
        let mut stop = |argv: fn(&str) -> Vec<String>, pid: String, rest: &[String]| {
            c.push(ign(cmd_v(argv(&pid))));
            files.push(pid);
            files.extend(rest.iter().cloned());
        };
        if !n.ns.dhcp_servers.is_empty() {
            let (pid, leases, log) = dhcp::server_paths(&n.name);
            stop(dhcp::kill_argv, pid, &[leases, log]);
        }
        if n.ns.dhcp_servers.iter().any(|s| s.pxe.is_some()) {
            tftp.push(pxe::node_dir(&n.name));
        }
        if n.ns.dhcp_relay.is_some() {
            let (pid, log) = dhcp::relay_paths(&n.name);
            stop(dhcp::kill_argv, pid, &[log]);
        }
        if client != dhcp::Client::Dhclient {
            for i in dhcp_client_ifaces(t, n) {
                let (pid, leases) = dhcp::client_paths(&n.name, &i);
                stop(dhcp::stop_argv, pid, &[leases]);
            }
        }
        if !n.ns.ra.is_empty() {
            let (pid, leases, log) = dhcp::ra_paths(&n.name);
            stop(dhcp::kill_argv, pid, &[leases, log]);
        }
        // `dhclient` och hjälpslingan stoppas av ett eget skript, som också
        // tar bort deras filer.
        if client == dhcp::Client::Dhclient {
            for i in dhcp_client_ifaces(t, n) {
                c.push(ign(cmd_v(dhclient::stop_argv(&n.name, &i, false))));
            }
        }
        for (i, mode) in auto6_ifaces(t, n) {
            if mode == Auto6::Dhcp6 {
                c.push(ign(cmd_v(dhclient::stop_argv(&n.name, &i, true))));
            }
        }
    }
    for d in &tftp {
        c.push(ign(cmd(&["rm", "-rf", d])));
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", dhcp::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", dhcp::RUN_PARENT])));
    } else if !files.is_empty() {
        let mut a = vec!["rm".to_string(), "-f".to_string()];
        a.extend(files);
        c.push(ign(cmd_v(a)));
    }
    steps.extend(step("DHCP", c));

    // Tunnlarnas `charon` stoppas före tjänsterna (som tar bort katalogen).
    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| t.is_here(n.id) && dirty(n.id)) {
        let stop = gre::teardown_argv(n);
        if stop.is_empty() {
            continue;
        }
        c.extend(stop.into_iter().map(|a| ign(cmd_v(a))));
        if !has_services(n) {
            c.push(ign(cmd(&["rm", "-rf", &services::node_dir(&n.name)])));
            c.push(ign(cmd(&["rmdir", services::RUN_DIR])));
            c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        }
    }
    steps.extend(step("Tunnlar", c));

    // Loggkällorna till SIEM stoppas före tjänsterna.
    let mut c = Vec::new();
    for s in crate::siem::setups(t) {
        let Some(n) = t.node(s.node) else { continue };
        if !(dirty(s.node) || sel.siem.contains(&s.node)) {
            continue;
        }
        c.push(ign(cmd_v(crate::siem::stop_argv(&s.name))));
        c.push(ign(cmd(&["rm", "-rf", &crate::siem::source_dir(&s.name)])));
        if !has_services(n) && gre::teardown_argv(n).is_empty() {
            c.push(ign(cmd(&["rm", "-rf", &services::node_dir(&s.name)])));
            c.push(ign(cmd(&["rmdir", services::RUN_DIR])));
            c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        }
    }
    steps.extend(step("Loggkällor till SIEM", c));

    // Reläerna till AAA-servrarna.
    let mut c = Vec::new();
    for s in crate::ssh::aaa_setups(t, None) {
        if dirty(s.node) || sel.aaa.contains(&s.node) {
            c.push(ign(cmd_v(crate::ssh::aaa_stop_argv(&s.name))));
            c.push(ign(cmd(&["rm", "-rf", &crate::ssh::aaa_relay_dir(&s.name)])));
        }
    }
    steps.extend(step("Relä till AAA-servrar", c));

    // SSH-reläerna.
    let mut c = Vec::new();
    for s in crate::ssh::setups(t, None) {
        let Some(n) = t.node(s.node) else { continue };
        if !(dirty(s.node) || sel.ssh.contains(&s.node)) {
            continue;
        }
        c.push(ign(cmd_v(crate::ssh::stop_argv(&s.name))));
        c.push(ign(cmd(&["rm", "-rf", &crate::ssh::relay_dir(&s.name)])));
        // Nodens mapp bort om inget annat har något i den.
        let alone = !has_services(n)
            && gre::teardown_argv(n).is_empty()
            && n.flow_export.is_none()
            && n.metrics.is_none()
            && n.ns.syslog_server.is_empty()
            && !n.lldp;
        if alone {
            c.push(ign(cmd(&["rm", "-rf", &services::node_dir(&s.name)])));
            c.push(ign(cmd(&["rmdir", services::RUN_DIR])));
            c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        }
    }
    steps.extend(step("SSH-relä", c));

    // Flödesexportörerna stoppas före tjänsterna och bryggorna.
    let mut c = Vec::new();
    for s in crate::flode::setups(t) {
        let Some(n) = t.node(s.node) else { continue };
        if !(dirty(s.node) || sel.flow.contains(&s.node)) {
            continue;
        }
        if s.ovs.is_some() {
            c.push(ign(cmd_v(crate::flode::sflow_clear_argv(&s.name))));
        }
        c.push(ign(cmd_v(crate::flode::stop_argv(&s.name))));
        c.push(ign(cmd(&["rm", "-rf", &crate::flode::exporter_dir(&s.name)])));
        if !has_services(n) && gre::teardown_argv(n).is_empty() {
            c.push(ign(cmd(&["rm", "-rf", &services::node_dir(&s.name)])));
            c.push(ign(cmd(&["rmdir", services::RUN_DIR])));
            c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        }
    }
    steps.extend(step("Flödesexport", c));

    let mut c = Vec::new();
    for s in matvarden::setups(t) {
        let Some(n) = t.node(s.node) else { continue };
        if !(dirty(s.node) || sel.metrics.contains(&s.node)) {
            continue;
        }
        c.push(ign(cmd_v(matvarden::exporter_stop_argv(&s.name))));
        c.push(ign(cmd(&["rm", "-rf", &matvarden::exporter_dir(&s.name)])));
        if !has_services(n) && gre::teardown_argv(n).is_empty() {
            c.push(ign(cmd(&["rm", "-rf", &services::node_dir(&s.name)])));
            c.push(ign(cmd(&["rmdir", services::RUN_DIR])));
            c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        }
    }
    for n in t.nodes.iter().filter(|n| n.container.grafana && dirty(n.id)) {
        c.push(ign(cmd(&["rm", "-rf", &grafana::dir(&n.name)])));
        if !has_services(n) {
            c.push(ign(cmd(&["rm", "-rf", &services::node_dir(&n.name)])));
            c.push(ign(cmd(&["rmdir", services::RUN_DIR])));
            c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        }
    }
    steps.extend(step("Mätvärden", c));

    // Tjänsterna stoppas före namnrymderna (annars lever processerna kvar i
    // dem), och deras filer tas bort.
    let mut c = Vec::new();
    // Datorerna slutar lita på labbets CA.
    if webcert::used(t) {
        for n in t.nodes.iter().filter(|n| webcert::trusts(n)) {
            let Some(ns) = n.netns() else { continue };
            if dirty(n.id) || sel.svc.contains(&n.id) {
                c.push(ign(cmd(&["rm", "-rf", &webcert::node_ssl_dir(ns)])));
                c.push(ign(cmd(&["rmdir", &dns::resolv_dir(ns)])));
            }
        }
        if t.nodes
            .iter()
            .filter(|n| {
                n.ns.services.iter().any(webcert::enabled) || wifi_enterprise::is_server_node(t, n.id)
            })
            .all(|n| dirty(n.id) || sel.svc.contains(&n.id))
        {
            c.push(ign(cmd(&["rm", "-rf", webcert::CA_DIR])));
            if !zerotrust::gateways(t).is_empty() {
                c.push(ign(cmd(&["rm", "-rf", zerotrust::CLIENT_DIR])));
            }
            c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        }
    }
    // Telefonerna före växeln: de avanmäler sig när de stoppas, och utan svar
    // från växeln dröjer det en halv minut innan de avslutas.
    for n in t.nodes.iter().filter(|n| n.ns.phone.is_some() && t.is_here(n.id)) {
        if dirty(n.id) || sel.svc.contains(&n.id) {
            c.push(ign(cmd_v(voip::phone::stop_argv(&n.name))));
        }
    }
    // Portaler som bara startas om: filerna och de förbrukade koderna behålls.
    for n in t.nodes.iter().filter(|n| {
        crate::gastportal::enabled(n)
            && sel.portal.contains(&n.id)
            && !(dirty(n.id) || sel.svc.contains(&n.id))
    }) {
        c.push(ign(in_ns_v(n.netns(), crate::gastportal::stop_argv(&n.name))));
    }
    let mut any = false;
    let mut all = true;
    for n in t.nodes.iter().filter(|n| has_services(n) && t.is_here(n.id)) {
        any = true;
        if !(dirty(n.id) || sel.svc.contains(&n.id)) {
            all = false;
            continue;
        }
        for i in 0..n.ns.services.len() {
            // IPS-läget: kö-regeln tas bort först, så att trafiken inte
            // skickas till en motor som håller på att stoppas.
            if ids::is_inline(&n.ns.services[i]) {
                c.push(ign(in_ns_v(n.netns(), ids::queue_argv(n, i, false))));
            }
            // WireGuard-tunneln stoppas inuti nodens namnrymd, där `wg0` finns.
            let stop = services::stop_argv(n, i);
            if vpn::is_wireguard(&n.ns.services[i]) {
                c.push(ign(in_ns_v(n.netns(), stop)));
            } else {
                c.push(ign(cmd_v(stop)));
            }
            if n.ns.services[i].kind == crate::model::ServiceKind::Mqtt {
                c.push(ign(cmd_v(crate::iot::broker::stop_engine_argv(n, i))));
            }
        }
        if n.ns.iot.is_some() {
            c.push(ign(cmd_v(crate::iot::device::stop_argv(&n.name))));
        }
        for role in crate::modbus::device::roles(n) {
            c.push(ign(cmd_v(crate::modbus::device::stop_argv(&n.name, role))));
        }
        if crate::gastportal::enabled(n) {
            c.push(ign(in_ns_v(n.netns(), crate::gastportal::stop_argv(&n.name))));
        }
        if ntp::has_client(n) {
            c.push(ign(cmd_v(ntp::client_stop_argv(&n.name))));
        }
        if syslog::target(n).is_some() {
            c.push(ign(cmd_v(syslog::client_stop_argv(&n.name))));
        }
        c.push(ign(cmd(&["rm", "-rf", &services::node_dir(&n.name)])));
        // Bind9 skriver under /var/cache/bind i stället för /run/natlabb/svc.
        if n.ns.services.iter().any(|s| s.engine == ServiceEngine::Bind9) {
            c.push(ign(cmd(&["rm", "-rf", &services::bind_node_dir(&n.name)])));
        }
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", services::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
        c.push(ign(cmd(&["rmdir", services::BIND_DIR])));
    }
    steps.extend(step("Tjänster", c));

    // keepalived stoppas medan kablarna finns kvar, så att den hinner lämna
    // över till nästa router.
    let mut c = Vec::new();
    let mut any = false;
    let mut all = true;
    for n in t.nodes.iter().filter(|n| vrrp::enabled(n) && t.is_here(n.id)) {
        any = true;
        if !(dirty(n.id) || sel.vrrp.contains(&n.id)) {
            all = false;
            continue;
        }
        c.push(ign(cmd_v(vrrp::stop_argv(&n.name))));
        c.push(ign(cmd(&["rm", "-rf", &vrrp::node_dir(&n.name)])));
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", vrrp::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    let mut any = false;
    let mut all = true;
    for n in t.nodes.iter().filter(|n| hsrp::enabled(n) && t.is_here(n.id)) {
        any = true;
        if !(dirty(n.id) || sel.hsrp.contains(&n.id)) {
            all = false;
            continue;
        }
        c.push(ign(cmd_v(hsrp::stop_argv(&n.name))));
        for (vif, _) in hsrp::groups(n) {
            c.push(ign(in_ns(n.netns(), &["ip", "link", "del", &vif])));
        }
        c.push(ign(cmd(&["rm", "-rf", &hsrp::node_dir(&n.name)])));
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", hsrp::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("Redundant gateway", c));

    let mut c = Vec::new();
    let mut any = false;
    let mut all = true;
    for n in t.nodes.iter().filter(|n| eigrp::enabled(n) && t.is_here(n.id)) {
        any = true;
        if !(dirty(n.id) || sel.eigrp.contains(&n.id)) {
            all = false;
            continue;
        }
        // Stoppet säger adjö till grannarna, så kablarna ska finnas kvar.
        c.push(ign(in_ns_v(n.netns(), eigrp::stop_argv(&n.name))));
        c.push(ign(cmd(&["rm", "-rf", &eigrp::node_dir(&n.name)])));
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", eigrp::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("EIGRP", c));

    // SD-WAN: agenten stoppas och tunnlarna tas bort före namnrymden.
    let c = sdwan::build(t)
        .filter(|_| sel.sdwan)
        .map(|net| {
            net.offices
                .iter()
                .map(|o| ign(in_ns_v(Some(&o.name), sdwan::down_argv(&o.name))))
                .collect()
        })
        .unwrap_or_default();
    steps.extend(step("SD-WAN", c));

    // Vakten för internetlänkarna stoppas före namnrymden.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| dirty(n.id) && !wan::watch_argv(n).is_empty())
    {
        c.push(ign(cmd_v(wan::stop_argv(&n.name))));
        c.push(ign(cmd(&["rm", "-rf", &wan::node_dir(&n.name)])));
    }
    if !c.is_empty()
        && t.nodes
            .iter()
            .all(|n| dirty(n.id) || wan::watch_argv(n).is_empty())
    {
        c.push(ign(cmd(&["rm", "-rf", wan::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("Internetlänkar och regler", c));

    // PPPoE stoppas före namnrymderna, kunderna före leverantörerna.
    let mut c = Vec::new();
    let mut any = false;
    let mut all = true;
    for side in ["client", "server"] {
        for n in t.nodes.iter().filter(|n| pppoe::enabled(n) && t.is_here(n.id)) {
            any = true;
            if !(dirty(n.id) || sel.pppoe.contains(&n.id)) {
                all = false;
                continue;
            }
            let has = match side {
                "client" => pppoe::client(n).is_some(),
                _ => pppoe::server(n).is_some(),
            };
            if !has {
                continue;
            }
            c.push(ign(cmd_v(pppoe::stop_argv(&n.name, side))));
            if side == "client" && !dirty(n.id) {
                let delete = format!("delete table ip {}", pppoe::TABLE);
                c.push(ign(in_ns(n.netns(), &["nft", &delete])));
            }
        }
    }
    for n in t
        .nodes
        .iter()
        .filter(|n| pppoe::enabled(n) && (dirty(n.id) || sel.pppoe.contains(&n.id)))
    {
        c.push(ign(cmd(&["rm", "-rf", &pppoe::node_dir(&n.name)])));
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", pppoe::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("PPPoE", c));

    // NAT64-översättaren stoppas före namnrymden.
    let mut c = Vec::new();
    let mut all = true;
    let mut any = false;
    for n in t.nodes.iter().filter(|n| nat64::of(n).is_some()) {
        any = true;
        if !dirty(n.id) {
            all = false;
            continue;
        }
        c.push(ign(cmd_v(nat64::stop_argv(&n.name))));
        c.push(ign(cmd(&["rm", "-rf", &nat64::node_dir(&n.name)])));
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", nat64::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("NAT64", c));

    // SRv6 i en router som inte byggs om tas bort innan det läggs på nytt.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| sel.srv6.contains(&n.id) && !dirty(n.id) && t.is_here(n.id))
    {
        for a in crate::srv6::clear_argv(t, n) {
            c.push(ign(in_ns_v(n.netns(), a)));
        }
    }
    steps.extend(step("SRv6", c));

    // Routingdemonerna stoppas före namnrymderna, av samma skäl som tjänsterna.
    let mut c = Vec::new();
    let mut any = false;
    let mut all = true;
    for n in t.nodes.iter().filter(|n| frr::enabled(n) && t.is_here(n.id)) {
        any = true;
        if !(dirty(n.id) || sel.frr.contains(&n.id)) {
            all = false;
            continue;
        }
        c.push(ign(cmd_v(frr::stop_argv(&n.name))));
        c.push(ign(cmd(&["rm", "-rf", &frr::node_dir(&n.name)])));
    }
    if any && all {
        c.push(ign(cmd(&["rm", "-rf", frr::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("Dynamisk routing", c));

    let mut c = Vec::new();
    for n in t.nodes.iter().filter(|n| n.kind == NodeKind::OvsSwitch) {
        // Stängs port security av på en brygga som ligger kvar tas bara
        // Nätlabbs flöden bort. Tas bryggan bort försvinner flödena med den.
        if !dirty(n.id) && sel.ps.contains(&n.id) && !portsecurity::secured_ports(t, n).is_empty() {
            c.push(ign(cmd_v(portsecurity::ovs_clear_argv(&n.name))));
        }
        if dirty(n.id) {
            c.push(ign(cmd(&["ovs-vsctl", "--if-exists", "del-br", &n.name])));
        }
    }
    steps.extend(step("Open vSwitch", c));

    // Snoopingtjänsten stoppas och reglerna tas bort innan portarna försvinner.
    let mut c = Vec::new();
    for n in phys
        .nodes
        .iter()
        .filter(|n| snoop::applies(n) && sel.snoops(n.id))
    {
        c.push(ign(cmd_v(snoop::stop_argv(n.id))));
        if n.kind == NodeKind::Switch {
            c.push(ign(cmd(&[
                "nft",
                &format!("delete table bridge {}", snoop::table_name(n.id)),
            ])));
        } else if !dirty(n.id) {
            c.push(ign(cmd_v(snoop::ovs_clear_argv(&n.name))));
        }
    }
    steps.extend(step(SNOOP_STEP, c));

    // Vakterna stoppas och port security-reglerna tas bort innan bryggan och
    // portarna försvinner. Katalogen med pid-filer tas bort när switchen rivs.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch() && (dirty(n.id) || sel.ps.contains(&n.id)))
    {
        let ports = portsecurity::secured_ports(t, n);
        if ports.is_empty() {
            continue;
        }
        for p in ports
            .iter()
            .filter(|p| p.cfg.violation == PortSecurityAction::Shutdown)
        {
            c.push(ign(cmd_v(portsecurity::stop_argv(n.id, &p.ifname))));
        }
        if n.kind == NodeKind::Switch {
            c.push(ign(cmd(&[
                "nft",
                &format!("delete table bridge {}", portsecurity::table_name(n.id)),
            ])));
        }
        if dirty(n.id) {
            c.push(ign(cmd(&["rm", "-rf", &portsecurity::switch_dir(n.id)])));
        } else {
            c.push(ign(cmd(&["rmdir", &portsecurity::switch_dir(n.id)])));
        }
    }
    // Hela mappen tas bort när alla switchar med vakter rivs.
    let secured: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch() && t.is_here(n.id) && !portsecurity::secured_ports(t, n).is_empty())
        .collect();
    if !secured.is_empty() && secured.iter().all(|n| dirty(n.id)) {
        c.push(ign(cmd(&["rm", "-rf", portsecurity::RUN_DIR])));
        c.push(ign(cmd(&["rmdir", portsecurity::RUN_PARENT])));
    }
    steps.extend(step("Port Security", c));

    // En containers namnrymd lever kvar när den kopplas ur, och tar inte med sig
    // veth-ändar och TAP:ar. De tas bort här, före `ip netns del`.
    let mut c = Vec::new();
    for l in phys.links.iter().filter(|l| sel.link(l.id)) {
        match classify(phys, &l.a, &l.b) {
            LinkKind::Veth(a, b) => {
                let (Some(pa), Some(pb)) = (phys.placement(a, b), phys.placement(b, a)) else {
                    continue;
                };
                // Att ta bort ena änden tar bort båda.
                if let Some((p, _)) = [(&pa, a), (&pb, b)]
                    .into_iter()
                    .find(|(_, e)| dirty(e.node) && is_container(t, e))
                {
                    c.push(ign(in_ns(p.ns.as_deref(), &["ip", "link", "del", &p.ifname])));
                }
            }
            LinkKind::Single { owner, single } => {
                let Some(p) = t.placement(owner, single) else {
                    continue;
                };
                if !(dirty(owner.node) && is_container(t, owner)) {
                    continue;
                }
                if is_kind(t, single, NodeKind::Vm) || t.node(single.node).is_some_and(|n| n.kind.is_cloud())
                {
                    c.push(ign(in_ns(p.ns.as_deref(), &["ip", "link", "del", &p.ifname])));
                } else {
                    // Ett befintligt kort flyttas tillbaka till datorns namnrymd.
                    c.push(ign(in_ns(
                        p.ns.as_deref(),
                        &["ip", "link", "set", &p.ifname, "netns", "1"],
                    )));
                }
            }
            LinkKind::None => {}
        }
    }
    steps.extend(step("Containrarnas kablar", c));

    // Vidarebefordrarna för krypterad DNS stoppas och deras filer tas bort.
    let mut c = Vec::new();
    for n in phys
        .nodes
        .iter()
        .filter(|n| crate::kryptdns::forwards(n) && (sel.node(n.id) || sel.dns_fwd.contains(&n.id)))
    {
        c.push(ign(cmd_v(crate::kryptdns::stop_argv(&n.name))));
        c.push(ign(cmd_v(crate::kryptdns::rm_argv(&n.name))));
    }
    steps.extend(step("Krypterad DNS", c));

    // Nodens egen resolv.conf ligger i datorns filsystem (inte i namnrymden),
    // så den tas bort innan namnrymden försvinner.
    let mut c = Vec::new();
    for n in t
        .nodes
        .iter()
        .filter(|n| n.creates_netns() && dirty(n.id) && !n.ns.nameservers.is_empty())
    {
        c.push(ign(cmd_v(dns::resolv_rm_argv(&n.name))));
        // Katalogen skapades av skriptet; ta bort den om den är tom.
        c.push(ign(cmd(&["rmdir", &dns::resolv_dir(&n.name)])));
    }
    let joined: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| ad::is_client(n) && dirty(n.id))
        .collect();
    for n in &joined {
        c.push(ign(cmd(&["rm", "-rf", &ad::client_dir(&n.name)])));
    }
    if !joined.is_empty() {
        c.push(ign(cmd(&["rmdir", ad::CLIENT_DIR])));
        c.push(ign(cmd(&["rmdir", services::RUN_PARENT])));
    }
    steps.extend(step("DNS", c));

    // Att ta bort namnrymden tar också bort veth-ändar och TAP:ar i den.
    let c = t
        .nodes
        .iter()
        .filter(|n| n.creates_netns() && dirty(n.id))
        .map(|n| ign(cmd(&["ip", "netns", "del", &n.name])))
        .collect();
    steps.extend(step("Namnrymder", c));

    // Bara containrar Nätlabb skapat tas bort (skriptet kontrollerar etiketten);
    // en befintlig container lämnas igång.
    let c = t
        .nodes
        .iter()
        .filter(|n| n.attaches_netns() && !n.container.existing && dirty(n.id))
        .map(|n| ign(cmd_v(container::rm_argv(n.container.engine, n.container_name()))))
        .collect();
    steps.extend(step("Containrar", c));
    let c = t
        .nodes
        .iter()
        .filter(|n| k8s::of(n).is_some() && dirty(n.id))
        .map(|n| ign(cmd_v(k8s::clean_argv(n.container_name()))))
        .collect();
    steps.extend(step("Kubernetes-data", c));

    // Bondet tas bort före sina kablar. I en namnrymd som tas bort försvinner
    // det av sig självt; en containers namnrymd lever kvar.
    let mut c = Vec::new();
    for g in bond::groups(phys).iter().filter(|g| sel.link(g.primary())) {
        for part in bond::parts(phys, g) {
            let node = part.node;
            let Some(n) = t.node(node) else { continue };
            let mut name = bond::iface_name(phys, node, part.primary());
            if n.kind == NodeKind::OvsSwitch {
                if g.second.is_some()
                    && g.mode == BondMode::Lacp
                    && let Some(port) = mlag::ovs_port_name(phys, g, node)
                {
                    name = port;
                }
                if !dirty(node) {
                    c.push(ign(cmd(&[
                        "ovs-vsctl",
                        "--if-exists",
                        "del-port",
                        &n.name,
                        &name,
                    ])));
                }
            } else if !(dirty(node) && n.creates_netns() && !n.attaches_netns()) {
                c.push(ign(in_ns(n.netns(), &["ip", "link", "del", &name])));
            }
        }
    }
    steps.extend(step("Länkaggregering", c));

    // En ände i en namnrymd som tas bort försvinner av sig själv.
    let gone = |e: &Endpoint| dirty(e.node) && t.node(e.node).is_some_and(|n| n.creates_netns());
    // En port i en orörd Open vSwitch måste lösgöras innan kabeln tas bort.
    let ovs_port = |c: &mut Vec<Cmd>, e: &Endpoint, ifname: &str| {
        if !dirty(e.node) && t.is_here(e.node) && is_kind(t, e, NodeKind::OvsSwitch) {
            let sw = &t.node(e.node).unwrap().name;
            c.push(ign(cmd(&["ovs-vsctl", "--if-exists", "del-port", sw, ifname])));
        }
    };
    let mut c = Vec::new();
    for l in phys.links.iter().filter(|l| sel.link(l.id)) {
        match classify(phys, &l.a, &l.b) {
            LinkKind::Veth(a, b) if crate::machines::cross(phys, l).is_some() => {
                let (e, peer) = if t.is_here(a.node) { (a, b) } else { (b, a) };
                let Some(p) = phys.placement(e, peer) else {
                    continue;
                };
                ovs_port(&mut c, e, &p.ifname);
                c.push(ign(in_ns(p.ns.as_deref(), &["ip", "link", "del", &p.ifname])));
            }
            LinkKind::Veth(a, b) => {
                let (Some(pa), Some(pb)) = (phys.placement(a, b), phys.placement(b, a)) else {
                    continue;
                };
                ovs_port(&mut c, a, &pa.ifname);
                ovs_port(&mut c, b, &pb.ifname);
                // Med MACsec tas veth-paret bort, och enheterna ovanpå följer med.
                let (mut pa, mut pb) = (pa, pb);
                if macsec::of(phys, l).is_some() {
                    pa.ifname = macsec::underlay(l.id, true);
                    pb.ifname = macsec::underlay(l.id, false);
                }
                if gone(a) || gone(b) {
                    // Kärnan städar en borttagen namnrymd i efterhand. Änden i datorns
                    // namnrymd eller hos en orörd granne tas därför bort här, annars kan
                    // namnet vara upptaget när kabeln byggs om direkt.
                    for (e, p) in [(a, &pa), (b, &pb)] {
                        if p.ns.is_none() || !gone(e) {
                            c.push(ign(in_ns(p.ns.as_deref(), &["ip", "link", "del", &p.ifname])));
                        }
                    }
                } else {
                    // Att ta bort ena änden tar bort båda.
                    c.push(ign(in_ns(pa.ns.as_deref(), &["ip", "link", "del", &pa.ifname])));
                }
            }
            LinkKind::Single { owner, single } => {
                let Some(p) = t.placement(owner, single) else {
                    continue;
                };
                if t.node(single.node)
                    .is_some_and(|n| n.kind.is_cloud() && cloud_active(t, n).is_none())
                {
                    continue;
                }
                ovs_port(&mut c, owner, &p.ifname);
                if is_kind(t, single, NodeKind::Vm) || t.node(single.node).is_some_and(|n| n.kind.is_cloud())
                {
                    if !gone(owner) {
                        c.push(ign(in_ns(p.ns.as_deref(), &["ip", "link", "del", &p.ifname])));
                    }
                } else if is_kind(t, owner, NodeKind::Switch) {
                    // Ett befintligt kort tas aldrig bort, bara loss från bryggan.
                    c.push(ign(cmd(&["ip", "link", "set", &p.ifname, "nomaster"])));
                }
            }
            LinkKind::None => {}
        }
    }
    // WireGuard i datorns egen namnrymd; att ta bort den avslutar också wireguard-go.
    for n in &t.nodes {
        if let Some((lid, ov)) = cloud_active(t, n)
            && sel.link(lid)
        {
            c.push(ign(cmd(&["ip", "link", "del", &ov.local_wg])));
        }
    }
    for n in &t.nodes {
        if is_root_host(n) && dirty(n.id) {
            for v in &n.ns.vxlans {
                c.push(ign(cmd(&["ip", "link", "del", &v.name])));
            }
        }
        if n.kind.is_switch() && dirty(n.id) {
            for v in &n.switch.vxlans {
                c.push(ign(cmd(&["ip", "link", "del", &v.name])));
            }
        }
        // Orörd värd vars underlay byts: tunnlarna skapas om.
        if n.kind == NodeKind::Host && !dirty(n.id) && sel.vx.contains(&n.id) {
            for v in &n.ns.vxlans {
                c.push(ign(in_ns(n.netns(), &["ip", "link", "del", &v.name])));
            }
        }
    }
    steps.extend(step("Värdens gränssnitt", c));

    let mut c: Vec<Cmd> = t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Switch && dirty(n.id))
        .map(|n| ign(cmd(&["ip", "link", "del", &n.name])))
        .collect();
    for n in t
        .nodes
        .iter()
        .filter(|n| is_root_host(n) && dirty(n.id) && needs_bridge(t, n))
    {
        c.push(ign(cmd(&["ip", "link", "del", n.ns.bridge_name()])));
    }
    steps.extend(step("Bryggor", c));

    let c = t
        .nodes
        .iter()
        .filter(|n| rstpd::applies(n) && dirty(n.id))
        .map(|n| {
            ign(cmd(&[
                "nft",
                &format!("delete table bridge {}", rstpd::table_name(n.id)),
            ]))
        })
        .collect();
    steps.extend(step("Spärrar för rapid spanning tree", c));

    Plan {
        steps,
        restore: Vec::new(),
    }
}

/// Avslutaren för en heredoc: `base`, förlängd tills ingen rad i `body` är likadan. Annars skulle
/// raderna efter den köras av skalet.
fn heredoc_end(base: &str, body: &str) -> String {
    let mut end = base.to_string();
    while body.lines().any(|l| l.trim_end() == end) {
        end.push('_');
    }
    end
}

/// En rad (eller en heredoc) för ett kommando. `quiet` lägger till
/// `2>/dev/null || true`; annars ger `ignore_error` bara `|| true`.
fn render_cmd(c: &Cmd, sudo: bool, quiet: bool) -> String {
    let mut s = String::new();
    if sudo {
        s.push_str("sudo ");
    }
    // `sh -c <flera rader>` skrivs som en heredoc till sh.
    if c.argv.len() == 3 && c.argv[0] == "sh" && c.argv[1] == "-c" && c.argv[2].contains('\n') {
        let end = heredoc_end("NATLABB_SH", &c.argv[2]);
        s.push_str(&format!("sh <<'{end}'\n"));
        s.push_str(c.argv[2].trim_end());
        s.push_str(&format!("\n{end}"));
        return s;
    }
    // `... nft <regelverk>` skrivs som en heredoc så att det går att läsa.
    let heredoc =
        c.argv.len() >= 2 && c.argv[c.argv.len() - 2] == "nft" && c.argv[c.argv.len() - 1].contains('\n');
    let n = c.argv.len();
    s.push_str(&cmd_line_raw(if heredoc { &c.argv[..n - 1] } else { &c.argv }));
    let end = c
        .argv
        .last()
        .map_or("EOF".into(), |body| heredoc_end("EOF", body));
    if heredoc {
        s.push_str(&format!(" -f - <<'{end}'"));
    }
    if quiet {
        s.push_str(" 2>/dev/null || true");
    } else if c.ignore_error {
        s.push_str(" || true");
    }
    if heredoc {
        s.push('\n');
        s.push_str(c.argv[n - 1].trim_end());
        s.push_str(&format!("\n{end}"));
    }
    s
}

/// Ett körbart bash-skript med en kommentar per steg.
pub fn to_shell_script(plan: &Plan, sudo: bool) -> String {
    let mut s = String::from(
        "#!/usr/bin/env bash\n# Skapat av natlabb. Bygger nätverket med riktiga Linuxkommandon.\nset -e\n",
    );
    for st in &plan.steps {
        let title: String = st
            .title
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        s.push_str(&format!("\n# {title}\n"));
        for c in &st.cmds {
            s.push_str(&render_cmd(c, sudo, false));
            s.push('\n');
        }
    }
    s
}

/// Ett kommando som en rad att visa eller kopiera, med citattecken där det behövs.
pub fn cmd_line(argv: &[String]) -> String {
    cmd_line_raw(&masked(argv))
}

/// Ska ett program som kanske saknas ändå vara med i planen? I enhetstesterna
/// alltid, så att de ger samma svar vad datorn än har installerat.
pub(crate) fn can_run(installed: bool) -> bool {
    installed || cfg!(test)
}

/// `$0` i skripten som får lösenord eller nycklar (base64) efter katalogen.
const SECRET_SCRIPTS: [&str; 24] = [
    crate::ad::SETUP_NAME,
    crate::ad::MEMBER_SETUP_NAME,
    crate::aaa::service::SETUP_NAME,
    crate::macsec::SETUP_NAME,
    crate::iot::broker::SETUP_NAME,
    crate::iot::device::SETUP_NAME,
    crate::gastportal::SETUP_NAME,
    crate::voip::pbx::SETUP_NAME,
    crate::voip::phone::SETUP_NAME,
    crate::vpn::OPENVPN_SETUP_NAME,
    crate::sdwan::WG_SETUP_NAME,
    crate::pppoe::SETUP_NAME,
    crate::wifi::SETUP_NAME,
    crate::frr::SECRET_SETUP_NAME,
    crate::fileserver::SETUP_NAME,
    crate::radius::SETUP_NAME,
    crate::dot1x::SWITCH_SETUP_NAME,
    crate::dot1x::CLIENT_SETUP_NAME,
    crate::postgres::SETUP_NAME,
    crate::ipsec::SETUP_NAME,
    crate::mail::SETUP_NAME,
    crate::ldap::SETUP_NAME,
    crate::monitor::AGENT_SETUP_NAME,
    crate::monitor::SETUP_NAME,
];

/// Byter ut argumenten efter katalogen för skripten i `SECRET_SCRIPTS`, så att
/// hemligheterna inte syns i förhandsgranskningen eller loggen.
fn masked(argv: &[String]) -> std::borrow::Cow<'_, [String]> {
    if argv.iter().any(|a| a.starts_with("--token=")) {
        return argv
            .iter()
            .map(|a| {
                if a.starts_with("--token=") {
                    "--token=<dolt>".to_string()
                } else {
                    a.clone()
                }
            })
            .collect::<Vec<_>>()
            .into();
    }
    let name = argv
        .windows(2)
        .position(|w| w[0] != "-c" && SECRET_SCRIPTS.contains(&w[1].as_str()));
    match name {
        Some(i) if argv.len() > i + 3 => {
            let mut v = argv[..i + 3].to_vec();
            v.push("<dolt>".into());
            v.into()
        }
        _ => argv.into(),
    }
}

/// Argumenten som journalen sparar: FRR:s konfiguration med BGP-lösenord
/// skrivs aldrig dit.
pub(crate) fn journal_argv(argv: &[String]) -> Vec<String> {
    if argv.iter().any(|a| {
        [
            crate::frr::SECRET_SETUP_NAME,
            crate::pppoe::SETUP_NAME,
            crate::wifi::SETUP_NAME,
            crate::macsec::SETUP_NAME,
            crate::sdwan::WG_SETUP_NAME,
            crate::voip::pbx::SETUP_NAME,
            crate::voip::phone::SETUP_NAME,
            crate::iot::broker::SETUP_NAME,
            crate::iot::device::SETUP_NAME,
            crate::aaa::service::SETUP_NAME,
        ]
        .contains(&a.as_str())
    }) {
        masked(argv).into_owned()
    } else {
        crate::dolda::for_log(argv)
    }
}

/// Som `cmd_line`, men utan maskning: för skript som ska kunna köras.
fn cmd_line_raw(argv: &[String]) -> String {
    // shell_words citerar även `=` och `,`; de är ofarliga i skalet och
    // gör raderna (`tag=110`, `trunks=110,120`) svårare att läsa.
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    argv.iter()
        .map(|a| {
            if !a.is_empty() && a.chars().all(safe) {
                a.clone()
            } else {
                shell_words::quote(a).into_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Den anslutna VM-nodens TAP-namn.
fn vm_tap(t: &Topology, vm: NodeId) -> Option<String> {
    let n = t.node(vm)?;
    if n.kind != NodeKind::Vm {
        return None;
    }
    let l = t.links_of(vm).next()?;
    let (mine, _) = l.ends_for(vm)?;
    Some(mine.iface.name.clone())
}

/// QEMU-kommandot som startar VM-noden `vm` med dess TAP-gränssnitt, eller
/// `None` om noden inte är en ansluten VM. Lägg till `ip netns exec <ns>`
/// först om TAP:en ligger i en namnrymd.
pub fn qemu_argv(t: &Topology, vm: NodeId) -> Option<Vec<String>> {
    let tap = vm_tap(t, vm)?;
    let n = t.node(vm)?;
    let mut argv: Vec<String> = Vec::new();
    if let Some(ns) = t.node_ns(vm) {
        argv.extend(["ip", "netns", "exec", &ns].map(String::from));
    }
    argv.extend(["qemu-system-x86_64", "-accel", "kvm", "-accel", "tcg", "-m"].map(String::from));
    argv.push(n.vm.memory_mb.to_string());
    argv.extend(["-name".to_string(), n.name.clone()]);
    argv.extend([
        "-netdev".to_string(),
        format!("tap,id=n0,ifname={tap},script=no,downscript=no"),
    ]);
    argv.extend([
        "-device".to_string(),
        format!("virtio-net-pci,netdev=n0,mac={}", n.vm.mac_for(vm)),
    ]);
    let disk = n.vm.disk.trim();
    if !disk.is_empty() {
        if disk.to_lowercase().ends_with(".iso") {
            argv.extend(["-cdrom".to_string(), disk.to_string()]);
        } else {
            argv.extend(["-drive".to_string(), format!("file={disk},if=virtio")]);
        }
    }
    if let Ok(extra) = shell_words::split(&n.vm.extra_args) {
        argv.extend(extra);
    }
    Some(argv)
}

/// Ett `<interface>`-block för libvirt som använder VM-nodens TAP.
pub fn libvirt_xml(t: &Topology, vm: NodeId) -> Option<String> {
    let tap = vm_tap(t, vm)?;
    let mac = t.node(vm)?.vm.mac_for(vm);
    Some(format!(
        "<interface type='ethernet'>\n  <mac address='{mac}'/>\n  <target dev='{tap}' managed='no'/>\n  <model type='virtio'/>\n</interface>"
    ))
}

/// Vilket skript `script` skriver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptKind {
    /// `bygg.sh`: bygger nätet från ingenting.
    Bygg,
    /// `riv.sh`: tar bort allt `bygg.sh` skapat; tål att köras när inget finns.
    Riv,
}

/// Ett fristående skript i samma stil som Nordviks `bygg.sh`/`riv.sh`
/// (rubrik, `set -euo pipefail`, kontroll av root, kommentar per steg).
pub fn script(t: &Topology, opts: &PlanOptions, kind: ScriptKind) -> String {
    if crate::machines::used(t) {
        return "#!/usr/bin/env bash\n# Labbet ligger på flera datorer och går inte att skriva som ett skript.\n# Bygg det med: sudo natlabb apply FIL\necho \"Bygg labbet med natlabb apply; det ligger på flera datorer.\" >&2\nexit 1\n".into();
    }
    let root = "[[ $EUID -eq 0 ]] || { echo \"Kör med sudo: sudo $0\"; exit 1; }\n";
    let down = teardown_plan(t);
    let mut s = String::from("#!/usr/bin/env bash\n");
    match kind {
        ScriptKind::Bygg => {
            let namn = if t.name.trim().is_empty() {
                "nätet"
            } else {
                t.name.trim()
            };
            s.push_str(&format!(
                "# bygg.sh – bygger {namn} från ingenting. Skapat av Nätlabb.\nset -euo pipefail\n"
            ));
            s.push_str(root);
            s.push_str("\n# Riv det som finns kvar, så att bygget alltid börjar från ingenting\n");
            for c in down.cmds() {
                s.push_str(&render_cmd(c, false, true));
                s.push('\n');
            }
            for st in &build_plan(t, opts).steps {
                s.push_str(&format!("\n# {}\n", st.title));
                for c in &st.cmds {
                    s.push_str(&render_cmd(c, false, false));
                    s.push('\n');
                }
            }
            s.push_str("\necho \"Klart. Kontrollera: sudo ip netns list\"\n");
        }
        ScriptKind::Riv => {
            s.push_str("# riv.sh – tar bort allt bygg.sh skapat. Tål att köras när inget finns.\nset -u\n");
            s.push_str(root);
            s.push('\n');
            for c in down.cmds() {
                s.push_str(&render_cmd(c, false, true));
                s.push('\n');
            }
            s.push_str("\necho \"--- namnrymder kvar:\"; ip netns list\n");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SubIface, VlanMode, Vxlan};

    fn lines(p: &Plan) -> Vec<String> {
        p.cmds().map(|c| cmd_line(&c.argv)).collect()
    }

    fn has(p: &Plan, l: &str) -> bool {
        lines(p).iter().any(|x| x == l)
    }

    /// Stoppar planen tjänsten med pid-filen `pid` (via det fasta skriptet)?
    fn stops(p: &Plan, pid: &str) -> bool {
        p.cmds().any(|c| {
            c.argv.iter().any(|a| a == crate::services::STOP_NAME) && c.argv.last().is_some_and(|a| a == pid)
        })
    }

    fn named(t: &mut Topology, k: NodeKind, name: &str) -> NodeId {
        let id = t.add_node(k, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.into();
        id
    }

    #[test]
    fn text_i_skriptet_kan_inte_avsluta_sin_heredoc() {
        let c = |argv: &[&str]| cmd(argv);
        // Avslutaren finns i texten: en annan väljs, så att resten inte körs av skalet.
        let s = render_cmd(&c(&["nft", "table ip t {}\nEOF\necho hej\nEOF_ "]), false, false);
        assert!(s.contains("<<'EOF__'\n") && s.ends_with("\nEOF__"), "{s}");
        let s = render_cmd(&c(&["sh", "-c", "true\nNATLABB_SH\ntrue"]), false, false);
        assert!(
            s.starts_with("sh <<'NATLABB_SH_'\n") && s.ends_with("\nNATLABB_SH_"),
            "{s}"
        );
        // En rubrik är alltid en enda kommentarrad.
        let p = Plan {
            steps: step("Hej\necho hej", vec![cmd(&["true"])]).into_iter().collect(),
            restore: Vec::new(),
        };
        assert!(to_shell_script(&p, false).contains("\n# Hej echo hej\ntrue\n"));
    }

    #[test]
    fn ovs_med_tagg() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "sw0");
        let fil = named(&mut t, NodeKind::Pc, "fil");
        let l = t.add_link(sw, fil);
        let lk = t.link_mut(l).unwrap();
        lk.a.iface.vlan = VlanMode::Access(110);
        lk.b.iface.addrs = vec![" 10.10.110.10/24 ".into(), "".into()];
        lk.b.iface.mtu = Some(1400);
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        assert!(v.contains(&"ovs-vsctl --may-exist add-br sw0".to_string()));
        assert!(v.contains(&"ovs-vsctl --may-exist add-port sw0 v-fil tag=110".to_string()));
        assert!(v.contains(&"ip link add name v-fil type veth peer name eth0 netns fil".to_string()));
        assert!(v.contains(&"ip netns exec fil ip addr add 10.10.110.10/24 dev eth0".to_string()));
        assert!(v.contains(&"ip netns exec fil ip link set eth0 mtu 1400".to_string()));
        assert!(v.contains(&"ip netns exec fil sysctl -w net.ipv4.ip_forward=0".to_string()));
        let sysctl = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a.contains("disable_ipv6")))
            .unwrap();
        assert!(sysctl.ignore_error);
    }

    #[test]
    fn ovs_trunk() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "sw0");
        let r = named(&mut t, NodeKind::Router, "r1");
        let l = t.add_link(sw, r);
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![110, 120]);
        let p = build_plan(&t, &PlanOptions::default());
        assert!(has(&p, "ovs-vsctl --may-exist add-port sw0 v-r1 trunks=110,120"));
        assert!(has(&p, "ip netns exec r1 sysctl -w net.ipv4.ip_forward=1"));
    }

    #[test]
    fn linuxswitch_access_vlan() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br1");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(110);
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        // VLAN-filtrering slås på före portens VLAN, och bara en gång.
        let i = v
            .iter()
            .position(|x| x == "ip link set br1 type bridge vlan_filtering 1")
            .unwrap();
        let j = v
            .iter()
            .position(|x| x == "bridge vlan add dev v-pc1 vid 110 pvid untagged")
            .unwrap();
        assert!(i < j, "{v:?}");
        assert_eq!(
            v.iter()
                .filter(|x| *x == "ip link set br1 type bridge vlan_filtering 1")
                .count(),
            1
        );
        assert!(v.contains(&"bridge vlan del dev v-pc1 vid 1".to_string()));
        assert!(!v.iter().any(|x| x.starts_with("ovs-vsctl")), "{v:?}");
    }

    #[test]
    fn lldp_startas_om_utan_att_noden_byggs_om() {
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Pc, "pc1");
        let b = named(&mut t, NodeKind::Switch, "br1");
        t.add_link(a, b);
        let mut on = t.clone();
        on.node_mut(a).unwrap().lldp = true;
        let opts = PlanOptions::default();
        let config = crate::lldp::config(&on, on.node(a).unwrap()).unwrap();
        let start = crate::lldp::start_argv(&config);
        for (old, new, want) in [(&t, &on, &start), (&on, &t, &crate::lldp::stop_argv(a))] {
            let p = diff_plan(old, new, &opts);
            assert!(p.cmds().any(|c| c.argv == *want), "{:?}", lines(&p));
            assert!(
                !lines(&p)
                    .iter()
                    .any(|x| x.contains("netns add") || x.contains("netns del")),
                "{:?}",
                lines(&p)
            );
        }
    }

    #[test]
    fn rstp_pa_linuxbryggan() {
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Switch, "br1");
        let b = named(&mut t, NodeKind::Switch, "br2");
        let l = t.add_link(a, b);
        t.node_mut(a).unwrap().switch.stp = true;
        let opts = PlanOptions::default();
        // Utan RSTP är det kärnans STP som förut, och inget nytt körs.
        let old = build_plan(&t, &opts);
        assert!(
            lines(&old)
                .iter()
                .any(|x| x == "ip link add name br1 type bridge stp_state 1")
        );
        assert!(!lines(&old).iter().any(|x| x.contains("rstp")));

        t.node_mut(a).unwrap().switch.rstp = true;
        let p = build_plan(&t, &opts);
        let start = crate::rstpd::start_argv(&crate::rstpd::config(&t, t.node(a).unwrap()));
        let all: Vec<&Cmd> = p.cmds().collect();
        let at = |argv: &[String]| all.iter().position(|c| c.argv == argv).unwrap();
        let table = ["nft".to_string(), crate::rstpd::script(a, "br1")];
        let veth = all
            .iter()
            .position(|c| c.argv.iter().any(|x| x == "veth"))
            .unwrap();
        assert!(lines(&p).iter().any(|x| x == "ip link add name br1 type bridge"));
        // Spärren före kablarna, tjänsten efter dem.
        assert!(at(&table) < veth && veth < at(&start));
        let down = teardown_plan(&t);
        for c in p.cmds().chain(down.cmds()) {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        }
        // Spärren tas bort efter bryggan.
        let d = lines(&down);
        let pos = |s: &str| d.iter().position(|x| x.contains(s)).unwrap();
        assert!(pos("rstpd stop") < pos("ip link del br1"));
        assert!(pos("ip link del br1") < pos("delete table bridge natlabb_rstp_"));

        // Bara en ny portkostnad: tjänsten startas om, bryggan ligger kvar.
        let mut new = t.clone();
        new.link_mut(l).unwrap().a.iface.stp_cost = Some(10);
        let diff = lines(&diff_plan(&t, &new, &opts));
        assert!(diff.iter().any(|x| x.contains("rstpd stop")), "{diff:?}");
        assert!(
            diff.iter()
                .any(|x| x.contains("rstpd start") && x.ends_with(",10,128"))
        );
        assert!(!diff.iter().any(|x| x == "ip link del br1"), "{diff:?}");
    }

    #[test]
    fn port_security_pa_linuxbryggan() {
        use crate::model::{PortSecurity, PortSecurityAction};
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br1");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 2,
            sticky: true,
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
        let p = build_plan(&t, &PlanOptions::default());
        let table = crate::portsecurity::table_name(sw);
        let del = ["nft".to_string(), format!("delete table bridge {table}")];
        // Bygget skapar tabellen med `add`/`flush`, utan ett separat `delete`.
        assert!(!p.cmds().any(|c| c.argv == del), "{:?}", lines(&p));
        let rules = p
            .cmds()
            .find(|c| c.argv.len() == 2 && c.argv[0] == "nft" && c.argv[1].starts_with("add table bridge"))
            .expect("port security-reglerna saknas");
        let text = &rules.argv[1];
        assert!(text.starts_with(&format!("add table bridge {table}\n")));
        assert!(text.contains("iifname \"v-pc1\" jump c0"));
        assert!(text.contains("flags dynamic\n"));
        assert!(text.contains("size 2"));
        assert!(text.contains("log prefix \"natlabb ps v-pc1 \""));
        // En misslyckad uppbyggnad tar bort tabellen igen.
        assert_eq!(rules.undo.as_deref(), Some(&del[..]));
        // Reglerna skrivs efter gränssnittet (portarna sitter i bryggan) och
        // före routing.
        let title = |s: &str| p.steps.iter().position(|st| st.title == s).unwrap();
        assert!(title("Gränssnitt") < title("Port Security"));
        assert!(title("Port Security") < title("Routing"));

        // Stängs port security av tas tabellen bort och byggs inte igen.
        let mut new = t.clone();
        new.link_mut(l).unwrap().a.iface.port_security = None;
        let d = diff_plan(&t, &new, &PlanOptions::default());
        assert!(d.cmds().any(|c| c.argv == del));
        assert!(
            !d.cmds().any(|c| c.argv.len() == 2
                && c.argv[0] == "nft"
                && c.argv[1].starts_with("add table bridge"))
        );
    }

    #[test]
    fn snooping_byggs_om_utan_att_switchen_rivs() {
        let mut t = crate::templates::all()
            .into_iter()
            .find(|x| x.id == "dhcp")
            .map(|x| (x.build)())
            .unwrap();
        let sw = t.nodes.iter().find(|n| n.kind.is_switch()).unwrap().id;
        t.node_mut(sw).unwrap().kind = NodeKind::Switch;
        let off = t.clone();
        let trusted = crate::snoop::suggest(&t, sw);
        t.node_mut(sw).unwrap().switch.snooping = Some(crate::model::Snooping {
            trusted,
            rate_limit: None,
            ..Default::default()
        });
        let opts = PlanOptions::default();
        let lines = |p: Plan| p.cmds().map(|c| cmd_line(&c.argv)).collect::<Vec<_>>();
        let all = lines(build_plan(&t, &opts));
        let at = |s: &str| {
            all.iter()
                .position(|l| l.contains(s))
                .unwrap_or_else(|| panic!("{s}: {all:#?}"))
        };
        // Spärren före portarna, tjänsten före DHCP-klienterna.
        assert!(at("table bridge natlabb_snoop_") < at(" master "));
        assert!(at("snoopd start") < at("dhclient"));
        let on = lines(diff_plan(&off, &t, &opts));
        assert!(on.iter().any(|l| l.contains("snoopd start")), "{on:#?}");
        assert!(on.iter().any(|l| l.contains("dhclient")), "{on:#?}");
        let gone = lines(diff_plan(&t, &off, &opts));
        assert!(gone.iter().any(|l| l.contains("snoopd stop")), "{gone:#?}");
        assert!(
            gone.iter()
                .any(|l| l.contains("delete table bridge natlabb_snoop_")),
            "{gone:#?}"
        );
        for v in [&on, &gone] {
            assert!(
                !v.iter()
                    .any(|l| l.contains("ip link add") || l.contains("ip link del")),
                "{v:#?}"
            );
        }
        // En betrodd port till: tabellen ersätts, tjänsten stoppas aldrig.
        let mut more = t.clone();
        more.node_mut(sw)
            .unwrap()
            .switch
            .snooping
            .as_mut()
            .unwrap()
            .rate_limit = Some(10);
        let v = lines(diff_plan(&t, &more, &opts));
        assert!(v.iter().any(|l| l.contains("snoopd start")), "{v:#?}");
        assert!(
            !v.iter()
                .any(|l| l.contains("snoopd stop") || l.starts_with("nft 'delete table")),
            "{v:#?}"
        );
    }

    #[test]
    fn portspegling_byggs_om_utan_att_switchen_rivs() {
        let t = crate::templates::all()
            .into_iter()
            .find(|x| x.id == "span")
            .map(|x| (x.build)())
            .unwrap();
        let mut off = t.clone();
        off.nodes.iter_mut().for_each(|n| n.switch.mirrors.clear());
        let opts = PlanOptions::default();
        let lines = |p: Plan| p.cmds().map(|c| cmd_line(&c.argv)).collect::<Vec<_>>();
        let all = lines(build_plan(&t, &opts));
        let at = |s: &str| {
            all.iter()
                .position(|l| l.contains(s))
                .unwrap_or_else(|| panic!("{s}"))
        };
        assert!(at("master br0") < at("mirred egress mirror dev v-ids1"));
        assert!(
            all.iter()
                .any(|l| l.contains("ip netns exec ids1 ip link set eth0 arp off promisc on"))
        );
        // Av: filtren och spärren tas bort, ingen kabel eller brygga rörs.
        let v = lines(diff_plan(&t, &off, &opts));
        assert!(
            v.iter().any(|l| l.contains("tc filter del dev v-pc1 ingress")),
            "{v:#?}"
        );
        assert!(
            v.iter().any(|l| l.contains("tc qdisc del dev v-pc1 clsact")),
            "{v:#?}"
        );
        assert!(
            v.iter().any(|l| l.contains("delete table bridge natlabb_span_")),
            "{v:#?}"
        );
        assert!(v.iter().any(|l| l.contains("arp on promisc off")), "{v:#?}");
        assert!(
            !v.iter()
                .any(|l| l.contains("ip link add") || l.contains("ip link del")),
            "{v:#?}"
        );
        // Oförändrad spegling rörs inte.
        assert!(lines(diff_plan(&t, &t, &opts)).is_empty());
        // En ombyggd källkabel får filtren igen.
        let mut new = t.clone();
        new.links[0].a.iface.mtu = Some(1400);
        let v = lines(diff_plan(&t, &new, &opts));
        assert!(v.iter().any(|l| l.contains("tc filter add dev v-pc1")), "{v:#?}");
    }

    #[test]
    fn port_security_vakt_och_aterstallning() {
        use crate::model::{PortSecurity, PortSecurityAction};
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br1");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
        let guard = crate::portsecurity::guard_argv(sw, NodeKind::Switch, "br1", "v-pc1");
        let stop = crate::portsecurity::stop_argv(sw, "v-pc1");
        let p = build_plan(&t, &PlanOptions::default());
        let g = p.cmds().find(|c| c.argv == guard).expect("vakten startas inte");
        assert_eq!(g.effect, Effect::Create);
        assert_eq!(g.undo.as_deref(), Some(&stop[..]));
        assert!(crate::allow::check(&guard).is_ok(), "{guard:?}");
        assert!(crate::allow::check(&stop).is_ok(), "{stop:?}");

        // Nedrivningen stoppar vakten före tabellen och katalogen tas bort.
        let td = teardown_plan(&t);
        assert!(td.cmds().any(|c| c.argv == stop), "{:?}", lines(&td));
        let rm = vec![
            "rm".to_string(),
            "-rf".to_string(),
            crate::portsecurity::switch_dir(sw),
        ];
        assert!(td.cmds().any(|c| c.argv == rm), "{:?}", lines(&td));
        let root = vec![
            "rm".to_string(),
            "-rf".to_string(),
            crate::portsecurity::RUN_DIR.to_string(),
        ];
        assert!(td.cmds().any(|c| c.argv == root), "{:?}", lines(&td));

        // Utan åtgärden "stäng av porten" startas ingen vakt.
        let mut restrict = t.clone();
        restrict.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            violation: PortSecurityAction::Restrict,
            ..PortSecurity::default()
        });
        let p = build_plan(&restrict, &PlanOptions::default());
        assert!(!p.cmds().any(|c| c.argv == guard));

        // En ändrad åtgärd stoppar den gamla vakten och startar ingen ny.
        let d = diff_plan(&t, &restrict, &PlanOptions::default());
        assert!(d.cmds().any(|c| c.argv == stop), "{:?}", lines(&d));
        assert!(!d.cmds().any(|c| c.argv == guard));

        // Att slå på "stäng av porten" startar vakten i diffen.
        let d = diff_plan(&restrict, &t, &PlanOptions::default());
        assert!(d.cmds().any(|c| c.argv == guard), "{:?}", lines(&d));

        // Återställningen tömmer portens mängd och slår på porten.
        let reset = crate::portsecurity::reset_argv(&t, sw, "v-pc1").unwrap();
        assert!(reset.iter().all(|a| crate::allow::check(a).is_ok()), "{reset:?}");

        // Open vSwitch får en vakt som läser flödesräknaren i stället.
        let mut o = Topology::default();
        let sw = named(&mut o, NodeKind::OvsSwitch, "sw0");
        let pc = named(&mut o, NodeKind::Pc, "pc1");
        let l = o.add_link(sw, pc);
        o.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
        let guard = crate::portsecurity::guard_argv(sw, NodeKind::OvsSwitch, "sw0", "v-pc1");
        assert_eq!(guard[4], "ovs");
        let p = build_plan(&o, &PlanOptions::default());
        assert!(p.cmds().any(|c| c.argv == guard), "{:?}", lines(&p));
        assert!(crate::allow::check(&guard).is_ok(), "{guard:?}");
    }

    #[test]
    fn port_security_pa_en_open_vswitch() {
        use crate::model::{PortSecurity, PortSecurityAction};
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "sw0");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 2,
            sticky: true,
            violation: PortSecurityAction::Restrict,
            ..PortSecurity::default()
        });
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        // Inget nftables: Open vSwitch byggs med flöden.
        assert!(!v.iter().any(|x| x.contains("natlabb_ps_")), "{v:?}");
        let add: Vec<&String> = v
            .iter()
            .filter(|x| x.starts_with("ovs-ofctl add-flow sw0 "))
            .collect();
        assert!(!add.is_empty(), "{v:?}");
        // Flödena skrivs efter gränssnittet (portarna finns) och före routing.
        let title = |s: &str| p.steps.iter().position(|st| st.title == s).unwrap();
        assert!(title("Gränssnitt") < title("Port Security"));
        assert!(title("Port Security") < title("Routing"));
        // Första kommandot tar bort Nätlabbs gamla flöden.
        let i = v
            .iter()
            .position(|x| x.starts_with("ovs-ofctl del-flows sw0 "))
            .unwrap();
        let j = v
            .iter()
            .position(|x| x.starts_with("ovs-ofctl add-flow sw0 "))
            .unwrap();
        assert!(i < j, "{v:?}");
        assert!(v[i].contains("cookie=0x4e41544c00000000/0xffffffff00000000"));
        // Varje flöde har Nätlabbs kaka och släpps igenom säkerhetsreglerna.
        for c in p
            .cmds()
            .filter(|c| c.argv.first().is_some_and(|a| a == "ovs-ofctl"))
        {
            assert!(crate::allow::check(&c.argv).is_ok(), "{:?}", c.argv);
        }

        // Stängs port security av tas bara flödena bort, inte bryggan.
        let mut new = t.clone();
        new.link_mut(l).unwrap().a.iface.port_security = None;
        let d = diff_plan(&t, &new, &PlanOptions::default());
        let dv = lines(&d);
        assert!(
            dv.iter().any(|x| x.starts_with("ovs-ofctl del-flows sw0 ")),
            "{dv:?}"
        );
        // Bryggan ligger kvar: bara Nätlabbs flöden tas bort.
        assert!(
            !dv.iter()
                .any(|x| x.contains("del-br sw0") || x.contains("add-br sw0")),
            "{dv:?}"
        );
        assert!(
            !d.cmds()
                .any(|c| c.argv.len() == 4 && c.argv[0] == "ovs-ofctl" && c.argv[1] == "add-flow"),
            "{dv:?}"
        );

        // En ändrad adress på datorn bygger om kabeln. OVS-porten kan då få
        // ett nytt portnummer, så flödena skrivs om även om port security
        // inte ändrades.
        let mut moved = t.clone();
        moved.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        let d = diff_plan(&t, &moved, &PlanOptions::default());
        let dv = lines(&d);
        assert!(
            dv.iter().any(|x| x.starts_with("ovs-ofctl del-flows sw0 ")),
            "{dv:?}"
        );
        assert!(
            d.cmds()
                .any(|c| c.argv.len() == 4 && c.argv[0] == "ovs-ofctl" && c.argv[1] == "add-flow"),
            "{dv:?}"
        );
        assert!(
            !dv.iter()
                .any(|x| x.contains("del-br sw0") || x.contains("add-br sw0")),
            "{dv:?}"
        );
    }

    #[test]
    fn linuxswitch_trunk_with_native_vlan() {
        let mut t = Topology::default();
        let s1 = named(&mut t, NodeKind::Switch, "br1");
        let s2 = named(&mut t, NodeKind::Switch, "br2");
        let l = t.add_link(s1, s2);
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 20, 110]);
        t.link_mut(l).unwrap().a.iface.native_vlan = Some(110);
        t.link_mut(l).unwrap().b.iface.vlan = VlanMode::Trunk(vec![10, 20, 110]);
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        assert!(v.contains(&"bridge vlan del dev v-br2 vid 1".to_string()));
        assert!(v.contains(&"bridge vlan add dev v-br2 vid 10".to_string()));
        assert!(v.contains(&"bridge vlan add dev v-br2 vid 20".to_string()));
        // Native-VLAN:et bärs otaggat i stället för taggat.
        assert!(!v.contains(&"bridge vlan add dev v-br2 vid 110".to_string()));
        assert!(v.contains(&"bridge vlan add dev v-br2 vid 110 pvid untagged".to_string()));
        // Bara den ena änden har ett native-VLAN.
        assert!(v.contains(&"bridge vlan add dev v-br1 vid 110".to_string()));
        assert!(!v.contains(&"bridge vlan add dev v-br1 vid 110 pvid untagged".to_string()));
    }

    #[test]
    fn linuxswitch_without_vlan_has_no_filtering() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br1");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        t.add_link(sw, pc);
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        assert!(v.contains(&"ip link add name br1 type bridge".to_string()));
        assert!(!v.iter().any(|x| x.contains("vlan_filtering")), "{v:?}");
        assert!(!v.iter().any(|x| x.starts_with("bridge vlan")), "{v:?}");
    }

    #[test]
    fn veth_mellan_namnrymder() {
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Host, "vard-a");
        let b = named(&mut t, NodeKind::Host, "vard-b");
        let l = t.add_link(a, b);
        let lk = t.link_mut(l).unwrap();
        lk.a.iface.name = "ul-a".into();
        lk.b.iface.name = "ul-b".into();
        let p = build_plan(&t, &PlanOptions::default());
        assert!(has(
            &p,
            "ip link add name ul-a netns vard-a type veth peer name ul-b netns vard-b"
        ));
        // Ingen brygga utan bryggade ändar eller tunnlar.
        assert!(!lines(&p).iter().any(|x| x.contains("type bridge")));
    }

    #[test]
    fn host_brygga_och_vxlan() {
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Host, "vard-a");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let b = named(&mut t, NodeKind::Host, "vard-b");
        let l1 = t.add_link(a, pc);
        let l2 = t.add_link(a, b);
        t.link_mut(l2).unwrap().a.iface.name = "ul-a".into();
        assert!(t.link(l1).unwrap().a.iface.bridged);
        t.node_mut(a).unwrap().ns.vxlans.push(Vxlan {
            local: "10.0.0.1".into(),
            remote: "10.0.0.2".into(),
            dev: "ul-a".into(),
            ..Default::default()
        });
        let p = build_plan(&t, &PlanOptions::default());
        assert!(has(&p, "ip netns exec vard-a ip link set eth0 master br0"));
        assert!(!has(&p, "ip netns exec vard-a ip link set ul-a master br0"));
        let v = lines(&p);
        let i = v
            .iter()
            .position(|x| x == "ip netns exec vard-a ip link add name vxlan0 type vxlan id 110 dstport 4789 local 10.0.0.1 remote 10.0.0.2 dev ul-a")
            .unwrap();
        assert_eq!(v[i + 1], "ip netns exec vard-a ip link set vxlan0 master br0");
        assert_eq!(v[i + 2], "ip netns exec vard-a ip link set vxlan0 up");
    }

    #[test]
    fn vm_pa_linuxswitch() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br1");
        let vm = named(&mut t, NodeKind::Vm, "vm1");
        t.node_mut(sw).unwrap().switch.stp = true;
        t.add_link(sw, vm);
        let p = build_plan(
            &t,
            &PlanOptions {
                tap_owner_uid: Some(1000),
                ..Default::default()
            },
        );
        let v = lines(&p);
        assert!(v.contains(&"ip link add name br1 type bridge stp_state 1".to_string()));
        assert!(v.contains(&"ip tuntap add dev tap-vm1 mode tap user 1000".to_string()));
        assert!(v.contains(&"ip link set tap-vm1 master br1".to_string()));
        assert!(v.contains(&"ip link set tap-vm1 up".to_string()));
        let p = build_plan(&t, &PlanOptions::default());
        assert!(has(&p, "ip tuntap add dev tap-vm1 mode tap"));
    }

    #[test]
    fn vm_i_namnrymd_och_externt_kort() {
        let mut t = Topology::default();
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let vm = named(&mut t, NodeKind::Vm, "vm1");
        let ext = named(&mut t, NodeKind::External, "virbr0");
        t.add_link(pc, vm);
        t.add_link(pc, ext);
        let p = build_plan(
            &t,
            &PlanOptions {
                tap_owner_uid: Some(1000),
                ..Default::default()
            },
        );
        assert!(has(&p, "ip tuntap add dev tap-vm1 mode tap"));
        assert!(has(&p, "ip link set tap-vm1 netns pc1"));
        assert!(has(&p, "ip link set virbr0 netns pc1"));
        assert!(!has(&p, "ip link add name virbr0 type veth"));
    }

    #[test]
    fn teardown_innehall() {
        let mut t = Topology::default();
        let ovs = named(&mut t, NodeKind::OvsSwitch, "sw0");
        let s1 = named(&mut t, NodeKind::Switch, "br1");
        let s2 = named(&mut t, NodeKind::Switch, "br2");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let vm = named(&mut t, NodeKind::Vm, "vm1");
        let ext = named(&mut t, NodeKind::External, "enp3s0");
        t.add_link(ovs, pc);
        t.add_link(s1, s2);
        t.add_link(s1, vm);
        t.add_link(s2, ext);
        let p = teardown_plan(&t);
        assert!(p.cmds().all(|c| c.ignore_error));
        let v = lines(&p);
        assert_eq!(v[0], "ovs-vsctl --if-exists del-br sw0");
        assert_eq!(v[1], "ip netns del pc1");
        assert!(v.contains(&"ip link del tap-vm1".to_string()));
        assert!(v.contains(&"ip link del v-br2".to_string()));
        assert!(v.contains(&"ip link set enp3s0 nomaster".to_string()));
        assert!(!v.iter().any(|x| x.starts_with("ip link del enp3s0")));
        assert_eq!(v[v.len() - 2], "ip link del br1");
        assert_eq!(v[v.len() - 1], "ip link del br2");
    }

    #[test]
    fn skript() {
        let mut t = Topology::default();
        named(&mut t, NodeKind::Pc, "pc1");
        let s = to_shell_script(&teardown_plan(&t), true);
        assert!(s.starts_with("#!/usr/bin/env bash\n"));
        assert!(s.contains("\nset -e\n"));
        assert!(s.contains("\n# Namnrymder\nsudo ip netns del pc1 || true\n"));
        let b = to_shell_script(&build_plan(&t, &PlanOptions::default()), false);
        assert!(b.contains("\nip netns add pc1\n"));
        assert!(!b.contains("sudo"));
    }

    #[test]
    fn citat_i_kommandorad() {
        let argv: Vec<String> = ["echo", "a b"].map(String::from).to_vec();
        assert_eq!(cmd_line(&argv), "echo 'a b'");
    }

    #[test]
    fn qemu_med_och_utan_namnrymd() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br1");
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let vm = named(&mut t, NodeKind::Vm, "vm1");
        let vm2 = named(&mut t, NodeKind::Vm, "vm2");
        t.add_link(sw, vm);
        t.add_link(pc, vm2);
        t.node_mut(vm).unwrap().vm.disk = "disk.qcow2".into();
        t.node_mut(vm).unwrap().vm.extra_args = "-vnc :1".into();
        t.node_mut(vm2).unwrap().vm.disk = "debian.ISO".into();
        let a = qemu_argv(&t, vm).unwrap();
        assert_eq!(
            cmd_line(&a),
            format!(
                "qemu-system-x86_64 -accel kvm -accel tcg -m 1024 -name vm1 -netdev tap,id=n0,ifname=tap-vm1,script=no,downscript=no -device virtio-net-pci,netdev=n0,mac={} -drive file=disk.qcow2,if=virtio -vnc :1",
                t.node(vm).unwrap().vm.mac_for(vm)
            )
        );
        let b = qemu_argv(&t, vm2).unwrap();
        assert_eq!(&b[..4], ["ip", "netns", "exec", "pc1"]);
        assert!(cmd_line(&b).contains("-cdrom debian.ISO"));
        assert!(qemu_argv(&t, sw).is_none());
        let lone = named(&mut t, NodeKind::Vm, "vm3");
        assert!(qemu_argv(&t, lone).is_none());
        assert!(libvirt_xml(&t, lone).is_none());
        let x = libvirt_xml(&t, vm).unwrap();
        assert!(x.starts_with("<interface type='ethernet'>\n  <mac address='52:54:00:4e:"));
        assert!(x.contains("<target dev='tap-vm1' managed='no'/>"));
        assert!(x.ends_with("</interface>"));
    }

    #[test]
    fn ovs_userspace_datapath() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::OvsSwitch, [0.0, 0.0]);
        t.node_mut(sw).unwrap().name = "sw0".into();
        let opts = PlanOptions {
            ovs_userspace: true,
            ..Default::default()
        };
        let v: Vec<String> = build_plan(&t, &opts).cmds().map(|c| cmd_line(&c.argv)).collect();
        assert!(v.contains(
            &"ovs-vsctl --may-exist add-br sw0 -- set bridge sw0 datapath_type=netdev".to_string()
        ));
        // Med en dator på switchen stängs checksumme-avlastningen av i dess namnrymd.
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "pc1".into();
        t.add_link(sw, pc);
        let p = build_plan(&t, &opts);
        let c = p
            .cmds()
            .find(|c| cmd_line(&c.argv) == "ip netns exec pc1 ethtool -K eth0 tx off")
            .expect("ethtool-steget saknas");
        assert!(c.ignore_error);
        assert!(crate::allow::check(&c.argv).is_ok());
        let kernel = build_plan(&t, &PlanOptions::default());
        assert!(!kernel.cmds().any(|c| c.argv.iter().any(|a| a == "ethtool")));
    }

    fn vx_bos() -> Vxlan {
        Vxlan {
            name: "vx-bos".into(),
            local: "172.16.0.1".into(),
            remote: "172.16.0.2".into(),
            vlan: VlanMode::Access(110),
            ..Default::default()
        }
    }

    #[test]
    fn router_pa_en_pinne() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "nv-gbg");
        let r = named(&mut t, NodeKind::Router, "r");
        let l = t.add_link(sw, r);
        let lk = t.link_mut(l).unwrap();
        lk.b.iface.name = "trunk".into();
        lk.b.iface.vlans = vec![
            SubIface {
                down: false,
                vid: 10,
                addrs: vec!["192.168.1.1/26".into()],
                mtu: None,
                vrf: String::new(),
            },
            SubIface {
                down: false,
                vid: 110,
                addrs: vec![],
                mtu: Some(1450),
                vrf: String::new(),
            },
        ];
        t.node_mut(r).unwrap().ns.nft = "table inet nordvik {\n  chain forward { }\n}\n".into();
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let i = v
            .iter()
            .position(|x| x == "ip netns exec r ip link set trunk up")
            .unwrap();
        assert_eq!(
            v[i + 1],
            "ip netns exec r ip link add link trunk name trunk.10 type vlan id 10"
        );
        assert_eq!(
            v[i + 2],
            "ip netns exec r ip addr add 192.168.1.1/26 dev trunk.10"
        );
        assert_eq!(v[i + 3], "ip netns exec r ip link set trunk.10 up");
        assert!(has(&p, "ip netns exec r ip link set trunk.110 mtu 1450"));
        assert_eq!(p.steps.last().unwrap().title, "Brandvägg och NAT");
        let sh = to_shell_script(&p, false);
        assert!(sh.contains(
            "\nip netns exec r nft -f - <<'EOF'\ntable inet nordvik {\n  chain forward { }\n}\nEOF\n"
        ));
        let b = script(&t, &PlanOptions::default(), ScriptKind::Bygg);
        assert!(b.contains("set -euo pipefail\n[[ $EUID -eq 0 ]]"));
        assert!(b.contains("ip netns del r 2>/dev/null || true\n"));
        assert!(b.ends_with("echo \"Klart. Kontrollera: sudo ip netns list\"\n"));
        let r = script(&t, &PlanOptions::default(), ScriptKind::Riv);
        assert!(r.contains("\nset -u\n") && r.ends_with("echo \"--- namnrymder kvar:\"; ip netns list\n"));
    }

    #[test]
    fn linuxrouter_med_nat_och_brandvagg() {
        let mut t = Topology::default();
        let r = named(&mut t, NodeKind::Router, "nat-r");
        {
            let n = t.node_mut(r).unwrap();
            n.ns.nat_iface = "eth1".into();
            n.ns.firewall = true;
            n.ns.forwards = vec![crate::model::ForwardPort {
                external: 8080,
                to: "10.0.0.10".into(),
                ..Default::default()
            }];
        }
        let p = build_plan(&t, &PlanOptions::default());
        let st = p.steps.iter().find(|s| s.title == "Brandvägg och NAT").unwrap();
        let c = st
            .cmds
            .iter()
            .find(|c| {
                c.argv
                    .starts_with(&["ip".into(), "netns".into(), "exec".into(), "nat-r".into()])
            })
            .expect("nft-kommandot saknas");
        let rules = c.argv.last().unwrap();
        assert!(rules.contains("oifname \"eth1\" masquerade"));
        assert!(rules.contains("iifname \"eth1\" tcp dport 8080 dnat to 10.0.0.10:8080"));
        assert!(rules.contains("policy drop") && rules.contains("ct state established,related accept"));
        // Kommandot klarar behörighetskontrollen, och skriptet blir en heredoc.
        assert!(crate::allow::check(&c.argv).is_ok());
        let sh = to_shell_script(&p, false);
        assert!(sh.contains("ip netns exec nat-r nft -f - <<'EOF'"));
        assert!(sh.contains("add table ip natlabb\nflush table ip natlabb\n"));
    }

    #[test]
    fn brandvaggen_kors_med_nft_och_anger_undo() {
        use crate::model::{FirewallAction, FirewallProto, FirewallRule, FirewallZone};
        let mut t = Topology::default();
        let r = named(&mut t, NodeKind::Router, "fw-r");
        {
            let n = t.node_mut(r).unwrap();
            n.ns.forwarding = true;
            n.ns.firewall_zones = vec![
                FirewallZone {
                    name: "inside".into(),
                    ifaces: vec!["eth0".into()],
                    policy: FirewallAction::Allow,
                },
                FirewallZone {
                    name: "outside".into(),
                    ifaces: vec!["eth1".into()],
                    policy: FirewallAction::Deny,
                },
            ];
            n.ns.firewall_rules = vec![
                FirewallRule {
                    in_zone: "inside".into(),
                    out_zone: "outside".into(),
                    proto: FirewallProto::Icmp,
                    action: FirewallAction::Allow,
                    log: true,
                    ..FirewallRule::default()
                },
                FirewallRule {
                    in_zone: "outside".into(),
                    out_zone: "inside".into(),
                    proto: FirewallProto::Icmp,
                    action: FirewallAction::Deny,
                    ..FirewallRule::default()
                },
            ];
        }
        let p = build_plan(&t, &PlanOptions::default());
        let st = p.steps.iter().find(|s| s.title == "Brandvägg och NAT").unwrap();
        let c = st
            .cmds
            .iter()
            .find(|c| {
                c.argv.len() == 6 && c.argv[4] == "nft" && c.argv[5].starts_with("add table ip natlabb_fw")
            })
            .expect("brandväggsreglerna saknas");
        assert!(c.argv[5].contains(
            "iifname { \"eth0\" } oifname { \"eth1\" } ip protocol icmp \
             log prefix \"natlabb regel 1 \" counter accept comment \"regel 1\""
        ));
        assert!(c.argv[5].contains(
            "iifname { \"eth1\" } oifname { \"eth0\" } ip protocol icmp counter drop comment \"regel 2\""
        ));
        // Kommandot klarar behörighetskontrollen, och tabellen får ett undo.
        assert!(crate::allow::check(&c.argv).is_ok());
        let undo: Vec<String> = ["ip", "netns", "exec", "fw-r", "nft", "delete table ip natlabb_fw"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(c.undo.as_deref(), Some(undo.as_slice()));
        // Skriptet blir en heredoc även för brandväggen.
        let sh = to_shell_script(&p, false);
        assert!(sh.contains(
            "ip netns exec fw-r nft -f - <<'EOF'\n\
             add table ip natlabb_fw\n\
             flush table ip natlabb_fw\n\
             table ip natlabb_fw {"
        ));
    }

    #[test]
    fn ovs_vxlanport() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "nv-gbg");
        t.node_mut(sw).unwrap().switch.vxlans = vec![vx_bos()];
        let p = build_plan(&t, &PlanOptions::default());
        assert!(has(
            &p,
            "ovs-vsctl --may-exist add-port nv-gbg vx-bos tag=110 -- set interface vx-bos type=vxlan options:remote_ip=172.16.0.2 options:local_ip=172.16.0.1 options:key=110 options:dst_port=4789"
        ));
        let p = build_plan(
            &t,
            &PlanOptions {
                ovs_userspace: true,
                ..Default::default()
            },
        );
        let v = lines(&p);
        assert!(v.contains(
            &"ovs-vsctl --may-exist add-br nv-gbg -- set bridge nv-gbg datapath_type=netdev".to_string()
        ));
        let i = v.iter().position(|x| x == "ip link add name vx-bos type vxlan id 110 dstport 4789 local 172.16.0.1 remote 172.16.0.2").unwrap();
        assert_eq!(v[i + 1], "ovs-vsctl --may-exist add-port nv-gbg vx-bos tag=110");
        assert_eq!(v[i + 2], "ip link set vx-bos up");
        assert!(has(&teardown_plan(&t), "ip link del vx-bos"));
    }

    #[test]
    fn linuxswitch_vxlanport() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br1");
        let mut v = vx_bos();
        v.dev = "ul-gbg".into();
        t.node_mut(sw).unwrap().switch.vxlans = vec![v];
        let p = build_plan(&t, &PlanOptions::default());
        assert!(has(
            &p,
            "ip link add name vx-bos type vxlan id 110 dstport 4789 local 172.16.0.1 remote 172.16.0.2 dev ul-gbg"
        ));
        assert!(has(&p, "ip link set vx-bos master br1"));
    }

    #[test]
    fn host_i_rot() {
        let mut t = Topology::default();
        let g = named(&mut t, NodeKind::Host, "gbg");
        let b = named(&mut t, NodeKind::Host, "vard-bos");
        let l = t.add_link(g, b);
        let lk = t.link_mut(l).unwrap();
        lk.a.iface.name = "ul-gbg".into();
        lk.a.iface.addrs = vec!["172.16.0.1/30".into()];
        lk.b.iface.name = "ul-bos".into();
        {
            let n = t.node_mut(g).unwrap();
            n.ns.in_root = true;
            n.ns.forwarding = true;
            n.ns.gateway = "1.2.3.4".into();
            n.ns.nft = "table inet x {}".into();
            n.ns.vxlans = vec![Vxlan {
                local: "172.16.0.1".into(),
                remote: "172.16.0.2".into(),
                dev: "ul-gbg".into(),
                ..Default::default()
            }];
        }
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        assert!(v.contains(&"ip link add name ul-gbg type veth peer name ul-bos netns vard-bos".to_string()));
        assert!(v.contains(&"ip addr add 172.16.0.1/30 dev ul-gbg".to_string()));
        assert!(v.contains(&"ip link set ul-gbg up".to_string()));
        assert!(v.contains(&"sysctl -w net.ipv6.conf.ul-gbg.disable_ipv6=1".to_string()));
        assert!(
            !v.iter()
                .any(|x| x.contains("netns add gbg") || x.contains("ip_forward") && x.contains("gbg"))
        );
        assert!(!v.iter().any(|x| x.contains("route add") || x.contains("nft")));
        // Bryggan finns i datorns namnrymd eftersom tunneln är bryggad.
        assert!(v.contains(&"ip link add name br0 type bridge".to_string()));
        assert!(v.contains(&"ip link add name vxlan0 type vxlan id 110 dstport 4789 local 172.16.0.1 remote 172.16.0.2 dev ul-gbg".to_string()));
        let d = teardown_plan(&t);
        let dv = lines(&d);
        assert!(!dv.contains(&"ip netns del gbg".to_string()));
        assert!(dv.contains(&"ip netns del vard-bos".to_string()));
        assert!(dv.contains(&"ip link del ul-gbg".to_string()));
        assert!(dv.contains(&"ip link del vxlan0".to_string()));
        assert!(dv.contains(&"ip link del br0".to_string()));
        assert!(d.cmds().all(|c| c.ignore_error));
    }

    #[test]
    fn nordvik_mall() {
        let Some(tp) = crate::templates::all().into_iter().find(|x| x.id == "nordvik") else {
            return;
        };
        let t = (tp.build)();
        let p = build_plan(&t, &PlanOptions::default());
        assert!(has(
            &p,
            "ovs-vsctl --may-exist add-port nv-gbg vx-bos tag=110 -- set interface vx-bos type=vxlan options:remote_ip=172.16.0.2 options:local_ip=172.16.0.1 options:key=110 options:dst_port=4789"
        ));
    }

    // ---- Azure ----

    fn az_topo(peer: NodeKind) -> (Topology, NodeId, NodeId, LinkId) {
        let mut t = Topology::default();
        let p = named(&mut t, peer, "peer");
        let az = named(&mut t, NodeKind::Azure, "az1");
        let l = t.add_link(p, az);
        let cfg = &mut t.node_mut(az).unwrap().azure;
        cfg.resource_group = "rg".into();
        cfg.vm_name = "vm".into();
        cfg.public_ip = "20.1.2.3".into();
        cfg.remote_pubkey = "PUBKEY=".into();
        (t, p, az, l)
    }

    /// Kommandona vi väntar oss för en ansluten Azure-nod, räknade från `overlay`.
    fn az_expect(t: &Topology, az: NodeId, userspace: bool) -> Vec<String> {
        let ov = azure::overlay(t, az).unwrap();
        let key = azure::local_key_path(&t.node(az).unwrap().azure)
            .display()
            .to_string();
        let mut v = vec![if userspace {
            format!("wireguard-go {}", ov.local_wg)
        } else {
            format!("ip link add name {} type wireguard", ov.local_wg)
        }];
        v.push(format!(
            "wg set {} private-key {key} peer PUBKEY= endpoint 20.1.2.3:{} allowed-ips {}/32 persistent-keepalive 25",
            ov.local_wg, ov.port, ov.remote
        ));
        v.push(format!("ip addr add {}/30 dev {}", ov.local, ov.local_wg));
        v.push(format!("ip link set {} up", ov.local_wg));
        v.push(format!(
            "ip link add name vx-az1 type vxlan id {} local {} remote {} dstport 4789 dev {}",
            ov.vni, ov.local, ov.remote, ov.local_wg
        ));
        v.push("ip link set vx-az1 mtu 1370".into());
        v
    }

    #[test]
    fn azure_pa_linuxswitch() {
        let (mut t, ..) = az_topo(NodeKind::Switch);
        let az = t.nodes.iter().find(|n| n.name == "az1").unwrap().id;
        t.node_mut(t.nodes.iter().find(|n| n.name == "peer").unwrap().id)
            .unwrap()
            .name = "br0".into();
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        for l in az_expect(&t, az, false) {
            assert!(v.contains(&l), "saknas: {l}\n{v:#?}");
        }
        assert!(v.contains(&"ip link set vx-az1 master br0".to_string()));
        assert!(v.contains(&"ip link set vx-az1 up".to_string()));
        // Tunneln skapas före placeringen.
        let pos = |s: &str| v.iter().position(|x| x == s).unwrap();
        assert!(pos("ip link set vx-az1 mtu 1370") < pos("ip link set vx-az1 master br0"));
    }

    #[test]
    fn azure_pa_dator() {
        let (mut t, p, az, l) = az_topo(NodeKind::Pc);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.9.0.1/24".into()];
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        for l in az_expect(&t, az, false) {
            assert!(v.contains(&l), "saknas: {l}");
        }
        let ns = &t.node(p).unwrap().name;
        assert!(v.contains(&format!("ip link set vx-az1 netns {ns}")));
        assert!(v.contains(&format!("ip netns exec {ns} ip addr add 10.9.0.1/24 dev vx-az1")));
        assert!(v.contains(&format!("ip netns exec {ns} ip link set vx-az1 up")));
    }

    #[test]
    fn azure_pa_ovs_accessport() {
        let (mut t, _, _, l) = az_topo(NodeKind::OvsSwitch);
        t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(110);
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        let sw = &t.nodes[0].name;
        assert!(v.contains(&format!("ovs-vsctl --may-exist add-port {sw} vx-az1 tag=110")));
    }

    #[test]
    fn azure_anvandarlage() {
        let (t, _, az, _) = az_topo(NodeKind::Switch);
        let opts = PlanOptions {
            wg_userspace: true,
            ..Default::default()
        };
        let v = lines(&build_plan(&t, &opts));
        for l in az_expect(&t, az, true) {
            assert!(v.contains(&l), "saknas: {l}");
        }
        assert!(!v.iter().any(|l| l.contains("type wireguard")));
    }

    #[test]
    fn azure_ej_ansluten_hoppas_over() {
        let (mut t, _, az, _) = az_topo(NodeKind::Switch);
        t.node_mut(az).unwrap().azure.remote_pubkey.clear();
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        assert!(
            !v.iter()
                .any(|l| l.contains("vx-az1") || l.contains("wireguard") || l.contains("wg ")),
            "{v:?}"
        );
        assert!(lines(&teardown_plan(&t)).iter().all(|l| !l.contains("vx-az1")));
    }

    #[test]
    fn azure_flera_kablar_hoppas_over() {
        let (mut t, p, az, _) = az_topo(NodeKind::Switch);
        t.add_link(p, az);
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        assert!(!v.iter().any(|l| l.contains("vx-az1")));
    }

    #[test]
    fn azure_teardown() {
        let (t, _, az, _) = az_topo(NodeKind::Pc);
        let v = lines(&teardown_plan(&t));
        let wg = azure::overlay(&t, az).unwrap().local_wg;
        // VXLAN-enheten i en namnrymd försvinner med den.
        assert!(v.contains(&"ip netns del peer".to_string()), "{v:?}");
        assert!(v.contains(&format!("ip link del {wg}")));
        assert!(teardown_plan(&t).cmds().all(|c| c.ignore_error));
        let (t, ..) = az_topo(NodeKind::Switch);
        assert!(lines(&teardown_plan(&t)).contains(&"ip link del vx-az1".to_string()));
    }

    #[test]
    fn azure_diff() {
        let (t, _, az, _) = az_topo(NodeKind::Switch);
        let opts = PlanOptions::default();
        // Adresser inuti Azure-VM:en rör inte tunneln.
        let mut u = t.clone();
        u.node_mut(az).unwrap().azure.addrs = vec!["10.9.0.9/24".into()];
        assert!(diff_plan(&t, &u, &opts).steps.is_empty());
        // Ny nyckel: tunneln byggs om.
        let mut u = t.clone();
        u.node_mut(az).unwrap().azure.remote_pubkey = "NY=".into();
        let v = lines(&diff_plan(&t, &u, &opts));
        let wg = azure::overlay(&t, az).unwrap().local_wg;
        assert!(v.contains(&format!("ip link del {wg}")));
        assert!(v.iter().any(|l| l.contains("peer NY=")));
        // Borttagen nod: bara nedrivning.
        let mut u = t.clone();
        u.remove_node(az);
        let v = lines(&diff_plan(&t, &u, &opts));
        assert!(v.contains(&"ip link del vx-az1".to_string()));
        assert!(!v.iter().any(|l| l.contains("wg set")));
    }

    #[test]
    fn azure_i_skript() {
        let (t, ..) = az_topo(NodeKind::Switch);
        let s = script(&t, &PlanOptions::default(), ScriptKind::Bygg);
        assert!(s.contains("# Azure-tunnlar (Azure-sidan sätts upp av Nätlabb med Anslut"));
    }

    // ---- diff_plan ----

    /// Switch `dt-sw` (OVS) med `dt-a` och `dt-b`, båda med adress och gateway.
    fn dt_base() -> (Topology, NodeId, NodeId, NodeId) {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "dt-sw");
        let a = named(&mut t, NodeKind::Pc, "dt-a");
        let b = named(&mut t, NodeKind::Pc, "dt-b");
        for (n, addr) in [(a, "10.77.0.1/24"), (b, "10.77.0.2/24")] {
            let l = t.add_link(sw, n);
            t.link_mut(l).unwrap().b.iface.addrs = vec![addr.into()];
            t.node_mut(n).unwrap().ns.gateway = "10.77.0.254".into();
        }
        (t, sw, a, b)
    }

    fn dp(old: &Topology, new: &Topology) -> Vec<String> {
        lines(&diff_plan(old, new, &PlanOptions::default()))
    }

    #[test]
    fn eigrp_startas_efter_rutterna_och_har_angra() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "eigrp")
            .unwrap()
            .build)();
        let opts = PlanOptions::default();
        let lines = |p: &Plan| -> Vec<String> { p.cmds().map(|c| c.argv.join(" ")).collect() };
        let plan = build_plan(&t, &opts);
        let up = lines(&plan);
        let pos = |v: &[String], x: &str| {
            v.iter()
                .position(|l| l.contains(x))
                .unwrap_or_else(|| panic!("{x}: {v:#?}"))
        };
        let start = "eigrp-vakt start /run/natlabb/eigrp/r1";
        assert!(pos(&up, "natlabb-eigrp /run/natlabb/eigrp/r1") < pos(&up, start));
        let daemon = plan.cmds().find(|c| c.argv.join(" ").contains(start)).unwrap();
        let undo = daemon.undo.as_ref().unwrap().join(" ");
        assert!(undo.contains("ip netns exec r1 "), "{undo}");
        assert!(undo.contains("eigrp-vakt stop /run/natlabb/eigrp/r1"), "{undo}");
        let down = lines(&teardown_plan(&t));
        assert!(pos(&down, "eigrp-vakt stop /run/natlabb/eigrp/r1") < pos(&down, "ip netns del r1"));
        assert!(pos(&down, "rm -rf /run/natlabb/eigrp") < pos(&down, "ip netns del r1"));

        // Ändrad fördröjning startar bara om r2:s tjänst.
        let mut new = t.clone();
        let r2 = new.nodes.iter_mut().find(|n| n.name == "r2").unwrap();
        r2.ns.eigrp.as_mut().unwrap().iface_mut("eth1").delay = 50;
        let d = lines(&diff_plan(&t, &new, &opts));
        assert!(
            pos(&d, "eigrp-vakt stop /run/natlabb/eigrp/r2")
                < pos(&d, "eigrp-vakt start /run/natlabb/eigrp/r2")
        );
        assert!(
            !d.iter()
                .any(|l| l.contains("eigrp/r1") || l.contains("netns del")),
            "{d:?}"
        );
        assert!(diff_plan(&t, &t, &opts).cmds().next().is_none());
    }

    #[test]
    fn hsrp_startas_efter_rutterna_och_har_angra() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "hsrp")
            .unwrap()
            .build)();
        let opts = PlanOptions::default();
        let lines = |p: &Plan| -> Vec<String> { p.cmds().map(|c| c.argv.join(" ")).collect() };
        let plan = build_plan(&t, &opts);
        let up = lines(&plan);
        let pos = |v: &[String], x: &str| v.iter().position(|l| l.contains(x)).unwrap();
        let start = "hsrp-vakt start /run/natlabb/hsrp/r1";
        assert!(pos(&up, "ip route add default via 100.64.1.1") < pos(&up, start));
        assert!(pos(&up, "natlabb-hsrp-hemlig") < pos(&up, start));
        assert!(pos(&up, "name hsrp0 address 00:00:0c:9f:f0:01 type macvlan") < pos(&up, start));
        // Lösenordet visas inte i förhandsgranskningen, och starten går att ångra.
        let daemon = plan.cmds().find(|c| c.argv.join(" ").contains(start)).unwrap();
        let undo = daemon.undo.as_ref().unwrap().join(" ");
        assert!(undo.contains("hsrp-vakt stop /run/natlabb/hsrp/r1"), "{undo}");
        let down = lines(&teardown_plan(&t));
        assert!(pos(&down, "hsrp-vakt stop /run/natlabb/hsrp/r1") < pos(&down, "ip netns del r1"));
        assert!(pos(&down, "rm -rf /run/natlabb/hsrp") < pos(&down, "ip netns del r1"));

        // En ändrad prioritet startar bara om r2:s tjänst.
        let mut new = t.clone();
        let r2 = new.nodes.iter_mut().find(|n| n.name == "r2").unwrap();
        r2.ns.hsrp[0].priority = 200;
        let d = lines(&diff_plan(&t, &new, &opts));
        assert!(
            pos(&d, "hsrp-vakt stop /run/natlabb/hsrp/r2") < pos(&d, "hsrp-vakt start /run/natlabb/hsrp/r2")
        );
        assert!(
            !d.iter().any(|l| l.contains("hsrp/r1") || l.contains("netns del")),
            "{d:?}"
        );
    }

    #[test]
    fn vrrp_startas_efter_rutterna_och_stoppas_fore_namnrymden() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "vrrp")
            .unwrap()
            .build)();
        let opts = PlanOptions::default();
        let lines = |p: &Plan| -> Vec<String> { p.cmds().map(|c| c.argv.join(" ")).collect() };
        let up = lines(&build_plan(&t, &opts));
        let pos = |v: &[String], x: &str| v.iter().position(|l| l.contains(x)).unwrap();
        assert!(
            pos(&up, "ip route add default via 100.64.1.1")
                < pos(&up, "natlabb-vrrp-start /run/natlabb/vrrp/r1")
        );
        let down = lines(&teardown_plan(&t));
        assert!(pos(&down, "natlabb-vrrp-stop /run/natlabb/vrrp/r1") < pos(&down, "ip netns del r1"));
        assert!(pos(&down, "rm -rf /run/natlabb/vrrp") < pos(&down, "ip netns del r1"));
        // En ändrad prioritet rör bara keepalived på den noden.
        let mut new = t.clone();
        let r2 = new.nodes.iter_mut().find(|n| n.name == "r2").unwrap();
        r2.ns.vrrp[0].priority = 200;
        let d = lines(&diff_plan(&t, &new, &opts));
        assert!(
            pos(&d, "natlabb-vrrp-stop /run/natlabb/vrrp/r2")
                < pos(&d, "natlabb-vrrp-start /run/natlabb/vrrp/r2")
        );
        assert!(
            !d.iter().any(|l| l.contains("vrrp/r1")
                || l.contains("ip link")
                || l.contains("ip route")
                || l.contains("nft")),
            "{d:?}"
        );
    }

    /// Två routrar med OSPF över en kabel och en statisk rutt på den ena.
    fn ospf_topo() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let r1 = named(&mut t, NodeKind::Router, "r1");
        let r2 = named(&mut t, NodeKind::Router, "r2");
        let l = t.add_link(r1, r2);
        let l = t.link_mut(l).unwrap();
        l.a.iface.name = "eth0".into();
        l.a.iface.addrs = vec!["10.0.0.1/30".into()];
        l.b.iface.name = "eth0".into();
        l.b.iface.addrs = vec!["10.0.0.2/30".into()];
        for id in [r1, r2] {
            let n = t.node_mut(id).unwrap();
            n.ns.forwarding = true;
            n.ns.routing.ospf = Some(crate::frr::Ospf {
                ifaces: vec![crate::frr::OspfIface {
                    iface: "eth0".into(),
                    ..Default::default()
                }],
                ..Default::default()
            });
        }
        t.node_mut(r1).unwrap().ns.gateway = "10.0.0.2".into();
        (t, r1, r2)
    }

    #[test]
    fn ospf_startas_efter_rutterna_och_stoppas_fore_namnrymden() {
        let (t, _, _) = ospf_topo();
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        let pos = |s: &str| {
            v.iter()
                .position(|l| l.contains(s))
                .unwrap_or_else(|| panic!("{s}: {v:#?}"))
        };
        assert!(pos("ip route add default via 10.0.0.2 proto static") < pos("natlabb-frr-start"));
        assert!(pos("natlabb-frr /run/natlabb/frr/r1") < pos("natlabb-frr-start /run/natlabb/frr/r1"));
        assert!(
            !v.iter()
                .any(|l| l.contains("ip route del") || l.contains("flush"))
        );
        let d = lines(&teardown_plan(&t));
        let pos = |s: &str| {
            d.iter()
                .position(|l| l.contains(s))
                .unwrap_or_else(|| panic!("{s}: {d:#?}"))
        };
        assert!(pos("natlabb-frr-stop /run/natlabb/frr/r1") < pos("ip netns del r1"));
        assert!(pos("rm -rf /run/natlabb/frr/r1") < pos("rmdir /run/natlabb"));
    }

    #[test]
    fn andrad_ospf_startar_bara_om_demonerna() {
        let (old, r1, _) = ospf_topo();
        let mut new = old.clone();
        new.node_mut(r1).unwrap().ns.routing.ospf.as_mut().unwrap().ifaces[0].cost = 50;
        let v = dp(&old, &new);
        assert!(
            v.iter()
                .any(|l| l.contains("natlabb-frr-stop /run/natlabb/frr/r1")),
            "{v:#?}"
        );
        assert!(
            v.iter()
                .any(|l| l.contains("natlabb-frr-start /run/natlabb/frr/r1"))
        );
        assert!(
            !v.iter().any(|l| l.contains("ip netns") && l.contains(" del ")),
            "{v:#?}"
        );
        assert!(
            !v.iter().any(|l| l.contains("frr/r2")
                || (l.contains("ip route") && !l.contains("natlabb-frr-start"))),
            "{v:#?}"
        );
        // Slås OSPF av stoppas demonerna och startas inte igen.
        new.node_mut(r1).unwrap().ns.routing = Default::default();
        let v = dp(&old, &new);
        assert!(
            v.iter()
                .any(|l| l.contains("natlabb-frr-stop /run/natlabb/frr/r1"))
        );
        assert!(!v.iter().any(|l| l.contains("natlabb-frr-start")));
    }

    #[test]
    fn diff_tom_och_position() {
        let (t, sw, ..) = dt_base();
        assert!(diff_plan(&t, &t, &PlanOptions::default()).steps.is_empty());
        let mut u = t.clone();
        u.node_mut(sw).unwrap().pos = [50.0, 9.0];
        assert!(diff_plan(&t, &u, &PlanOptions::default()).steps.is_empty());
    }

    #[test]
    fn diff_fran_och_till_tomt() {
        let (t, ..) = dt_base();
        let e = Topology::default();
        let o = PlanOptions::default();
        assert_eq!(diff_plan(&e, &t, &o), build_plan(&t, &o));
        assert_eq!(diff_plan(&t, &e, &o).steps, teardown_plan(&t).steps);
    }

    #[test]
    fn diff_ny_dator_och_kabel() {
        let (old, sw, ..) = dt_base();
        let mut new = old.clone();
        let c = named(&mut new, NodeKind::Pc, "dt-c");
        let l = new.add_link(sw, c);
        new.link_mut(l).unwrap().b.iface.addrs = vec!["10.77.0.3/24".into()];
        let v = dp(&old, &new);
        assert!(v.contains(&"ip netns add dt-c".to_string()));
        assert!(v.contains(&"ip link add name v-dt-c type veth peer name eth0 netns dt-c".to_string()));
        assert!(v.contains(&"ovs-vsctl --may-exist add-port dt-sw v-dt-c".to_string()));
        assert!(v.contains(&"ip netns exec dt-c ip addr add 10.77.0.3/24 dev eth0".to_string()));
        assert!(
            !v.iter().any(|x| x.contains("dt-a")
                || x.contains("dt-b")
                || x.contains("add-br")
                || x.contains("del"))
        );
    }

    #[test]
    fn hemligheter_doljs_i_kommandoraderna() {
        use crate::model::{Appliance, ServiceEngine};
        let mut t = Topology::default();
        for (i, a) in [
            Appliance::Epostserver,
            Appliance::Katalogserver,
            Appliance::Overvakning,
            Appliance::Vpn,
            Appliance::Vpn,
        ]
        .into_iter()
        .enumerate()
        {
            t.add_appliance(a, [i as f32 * 100.0, 0.0]);
        }
        let n = t.nodes.len();
        let l = t.add_link(t.nodes[n - 2].id, t.nodes[n - 1].id);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
        for (x, net) in [(n - 2, "10.1.0.0/24"), (n - 1, "10.2.0.0/24")] {
            let s = &mut t.nodes[x].ns.services[0];
            s.engine = ServiceEngine::Strongswan;
            s.ipsec_psk = "hemlig-nyckel".into();
            s.vpn_networks = vec![net.into()];
        }
        let p = build_plan(&t, &PlanOptions::default());
        let mut hidden = 0;
        for c in p.cmds() {
            let line = cmd_line(&c.argv);
            hidden += usize::from(line.contains("<dolt>"));
            // Långa base64-argument i ett skript med hemligheter får inte synas.
            if SECRET_SCRIPTS.iter().any(|s| c.argv.iter().any(|a| a == s)) {
                let last = c.argv.last().unwrap();
                assert!(!line.contains(last.as_str()), "{line}");
            }
        }
        // Övriga skript finns bara i planen när programmen är installerade.
        assert!(hidden >= 1, "{hidden}");
        for name in SECRET_SCRIPTS {
            let argv = ["ip", "netns", "exec", "n", "sh", "-c", "skript", name];
            let mut argv: Vec<String> = argv.map(String::from).to_vec();
            argv.extend(["/run/natlabb/svc/n", "aGVtbGln", "bnlja2Vs"].map(String::from));
            let line = cmd_line(&argv);
            assert!(line.ends_with("/run/natlabb/svc/n '<dolt>'"), "{line}");
            assert!(!line.contains("aGVtbGln"), "{line}");
        }
    }

    #[test]
    fn diff_ny_adress() {
        let (old, _, a, _) = dt_base();
        let mut new = old.clone();
        let l = new.links.iter().position(|l| l.b.node == a).unwrap();
        new.links[l].b.iface.addrs = vec!["10.77.0.9/24".into()];
        let v = dp(&old, &new);
        assert_eq!(v[0], "ovs-vsctl --if-exists del-port dt-sw v-dt-a");
        assert_eq!(v[1], "ip link del v-dt-a");
        assert!(v.contains(&"ip netns exec dt-a ip addr add 10.77.0.9/24 dev eth0".to_string()));
        assert!(v.contains(
            &"ip netns exec dt-a ip route replace default via 10.77.0.254 proto static".to_string()
        ));
        // Den orörda datorn glömmer bara den gamla MAC-adressen.
        let b: Vec<&String> = v.iter().filter(|x| x.contains("dt-b")).collect();
        assert_eq!(b, ["ip netns exec dt-b ip neigh flush all"]);
        assert!(!v.iter().any(|x| x.contains("netns add")
            || x.contains("netns del")
            || x.contains("add-br")
            || x.contains("ip_forward")));
        let plan = diff_plan(&old, &new, &PlanOptions::default());
        assert!(plan.cmds().take(2).all(|c| c.ignore_error));
    }

    #[test]
    fn access_listor_andras_utan_att_noden_byggs_om() {
        let old = (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "acl")
            .unwrap()
            .build)();
        let r = old.nodes.iter().find(|n| n.name == "r1").unwrap().id;
        let mut new = old.clone();
        new.node_mut(r).unwrap().ns.acls[0].entries[0].dst_port = None;
        let v = dp(&old, &new);
        assert!(v.iter().any(|c| c.contains("table ip natlabb_acl")));
        assert!(
            !v.iter()
                .any(|c| c.contains("netns del") || c.contains("netns add") || c.contains("link del"))
        );
        // Bindningarna bort: tabellen tas bort.
        new.node_mut(r).unwrap().ns.acl_bind.clear();
        let v = dp(&old, &new);
        assert!(
            v.iter()
                .any(|c| c.contains("delete table ip natlabb_acl") && !c.contains("chain")),
            "{v:?}"
        );
        // Oförändrat: inget om listorna.
        assert!(!dp(&old, &old).iter().any(|c| c.contains("natlabb_acl")));
    }

    #[test]
    fn ombyggd_dator_tar_bort_kabeln_innan_den_skapas_igen() {
        // Kärnan städar en borttagen namnrymd i efterhand; kabelns namn i datorns
        // namnrymd får inte vara upptaget när kabeln byggs om.
        let (old, _, a, _) = dt_base();
        let mut new = old.clone();
        new.node_mut(a).unwrap().ns.forwarding ^= true;
        let v = dp(&old, &new);
        let del = pos(&v, "ip link del v-dt-a");
        assert!(del > pos(&v, "ip netns del dt-a"));
        assert!(del < pos(&v, "ip link add name v-dt-a type veth peer name eth0 netns dt-a"));
        assert_eq!(v.last().unwrap(), "ip netns exec dt-b ip neigh flush all");
    }

    #[test]
    fn ombyggd_router_tar_bort_kabeln_hos_den_ororda_grannen() {
        let mut old = Topology::default();
        let r = old.add_node(NodeKind::Router, [0.0, 0.0]);
        let pc = old.add_node(NodeKind::Pc, [0.0, 0.0]);
        old.node_mut(r).unwrap().name = "r1".into();
        old.node_mut(pc).unwrap().name = "pc1".into();
        old.add_link(pc, r);
        let mut new = old.clone();
        new.node_mut(r).unwrap().ns.forwarding ^= true;
        let v = dp(&old, &new);
        let del = pos(&v, "ip netns exec pc1 ip link del eth0");
        assert!(del < pos(&v, "ip link add name eth0 netns pc1"), "{v:#?}");
        // Rivs båda försvinner kabeln med dem.
        let v = lines(&teardown_plan(&old));
        assert!(!v.iter().any(|c| c.contains("ip link del eth0")), "{v:#?}");
    }

    #[test]
    fn qos_queues_replace_netem_and_change_without_rebuild() {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let l = t.add_link(a, b);
        t.link_mut(l).unwrap().netem = Some(netem::Netem {
            rate_kbit: 10_000,
            ..Default::default()
        });
        let plain = t.clone();
        t.link_mut(l).unwrap().b.iface.qos = Some(crate::qos::Qos {
            rate_kbit: 0,
            classes: vec![crate::qos::QosClass {
                name: "ping".into(),
                priority: 0,
                matches: vec![crate::qos::QosMatch {
                    proto: crate::qos::QosProto::Icmp,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        });
        let opts = PlanOptions {
            no_netem: false,
            ..PlanOptions::default()
        };
        let lines = |p: &Plan| p.cmds().map(|c| c.argv.join(" ")).collect::<Vec<_>>().join("\n");
        let built = lines(&build_plan(&t, &opts));
        let router = &t.node(b).unwrap().name;
        assert!(
            built.contains(&format!(
                "netns exec {router} tc qdisc add dev eth0 root handle 1: htb"
            )),
            "{built}"
        );
        assert!(
            !built.contains(&format!(
                "netns exec {router} tc qdisc replace dev eth0 root netem"
            )),
            "{built}"
        );
        assert_eq!(built.matches("root netem").count(), 1, "{built}");

        let added = diff_plan(&plain, &t, &opts);
        let text = lines(&added);
        assert!(
            text.contains("htb") && !text.contains("netns add") && !text.contains("link add"),
            "{text}"
        );
        assert!(added.restore.iter().any(|s| s.title == QOS_STEP));
        let undo: Vec<_> = added.cmds().filter_map(|c| c.undo.clone()).collect();
        assert_eq!(undo.len(), 1, "{undo:?}");
        assert!(undo[0].join(" ").ends_with("tc qdisc del dev eth0 root"));

        let removed = lines(&diff_plan(&t, &plain, &opts));
        assert!(
            removed.contains("root netem rate 10000kbit") && !removed.contains("htb"),
            "{removed}"
        );
        assert!(diff_plan(&t, &t, &opts).cmds().next().is_none());

        let mut slower = t.clone();
        slower.link_mut(l).unwrap().netem.as_mut().unwrap().rate_kbit = 5_000;
        let changed = lines(&diff_plan(&t, &slower, &opts));
        assert!(changed.contains("rate 5000kbit ceil 5000kbit"), "{changed}");
        assert_eq!(changed.matches("root netem").count(), 1, "{changed}");
    }

    fn netem(delay_ms: u32) -> Option<netem::Netem> {
        Some(netem::Netem {
            delay_ms,
            ..netem::Netem::default()
        })
    }

    /// pc - sw1 = sw2 (två kablar i ett LACP-bond).
    fn bond_topo(sw2: NodeKind) -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let b = t.add_node(sw2, [0.0, 0.0]);
        t.add_link(a, b);
        t.add_link(a, b);
        bond::set(&mut t, a, b, Some(BondMode::Lacp)).unwrap();
        (t, a, b)
    }

    #[test]
    fn bond_byggs_av_medlemmarna() {
        let (t, _, _) = bond_topo(NodeKind::OvsSwitch);
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        let p = t.links[0].id;
        let pos = |x: &str| {
            v.iter()
                .position(|l| l.starts_with(x))
                .unwrap_or_else(|| panic!("{x}: {v:#?}"))
        };
        let add = pos(&format!("ip link add name nlbond{p}a type bond mode 802.3ad"));
        let member = pos(&format!("ip link set v-sw1 master nlbond{p}a"));
        assert!(add < member && member < pos("ip link set v-sw1 up"));
        assert!(member < pos(&format!("ip link set nlbond{p}a master br1")));
        assert!(v.iter().any(|l| {
            l.starts_with(&format!("ovs-vsctl --may-exist add-bond sw1 nlbond{p}b v-br1"))
                && l.contains("lacp=active")
        }));
        // Kablarna läggs aldrig som egna portar.
        assert!(
            !v.iter()
                .any(|l| l.contains("add-port") || l.starts_with("ip link set v-sw1 master br1"))
        );
        let down = lines(&teardown_plan(&t));
        let del = down
            .iter()
            .position(|l| *l == format!("ip link del nlbond{p}a"))
            .unwrap();
        assert!(del < down.iter().position(|l| l == "ip link del v-sw1").unwrap());
    }

    #[test]
    fn tre_kablar_i_aktiv_reserv_mot_open_vswitch_far_en_vakt() {
        let (mut t, a, b) = bond_topo(NodeKind::OvsSwitch);
        t.add_link(a, b);
        bond::set(&mut t, a, b, Some(BondMode::ActiveBackup)).unwrap();
        let has = |v: &[String], x: &str| v.iter().any(|l| l.contains(x));
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        assert!(has(&v, "natlabb-bond-watch"), "{v:#?}");
        assert!(has(&v, "miimon 100 all_slaves_active 1"), "{v:#?}");
        assert!(has(&lines(&teardown_plan(&t)), "natlabb-bond-stop"));
        for p in [build_plan(&t, &PlanOptions::default()), teardown_plan(&t)] {
            for c in p.cmds() {
                crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
            }
        }
    }

    #[test]
    fn bond_byggs_om_i_sin_helhet() {
        let (old, a, b) = bond_topo(NodeKind::Switch);
        let mut new = old.clone();
        bond::set(&mut new, a, b, Some(BondMode::ActiveBackup)).unwrap();
        let v = lines(&diff_plan(&old, &new, &PlanOptions::default()));
        assert_eq!(v.iter().filter(|l| l.contains("type veth")).count(), 2, "{v:#?}");
        assert!(v.iter().any(|l| l.contains("mode active-backup")));
        // Båda sidor föredrar samma kabel.
        let g = &bond::groups(&new)[0];
        for node in [a, b] {
            let name = bond::iface_name(&new, node, g.primary());
            let first = &bond::members(&new, g, node)[0].0;
            assert!(
                v.contains(&format!("ip link set {name} type bond primary {first}")),
                "{v:#?}"
            );
        }
        // En tredje kabel går med i bondet, och allt byggs om.
        let mut three = old.clone();
        three.add_link(a, b);
        let v = lines(&diff_plan(&old, &three, &PlanOptions::default()));
        assert_eq!(v.iter().filter(|l| l.contains("type veth")).count(), 3, "{v:#?}");
    }

    /// Server mot sw1 och sw2, som har en kabel emellan.
    fn mlag_topo(mode: BondMode) -> Topology {
        let mut t = Topology::default();
        let h = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let s1 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let s2 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.add_link(h, s1);
        t.add_link(h, s2);
        t.add_link(s1, s2);
        t.links[0].a.iface.addrs = vec!["10.0.0.1/24".into()];
        bond::set_dual(&mut t, h, s1, s2, Some(mode)).unwrap();
        t
    }

    #[test]
    fn mlag_byggs_rivs_och_andras() {
        let t = mlag_topo(BondMode::Lacp);
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        let (one, two) = (t.links[0].id, t.links[1].id);
        let has = |v: &[String], x: &str| v.iter().any(|l| l.contains(x));
        // Ett bond med båda kablarna på servern, och ett på varje switch med
        // samma identitet.
        assert!(has(&v, &format!("ip link set eth0 master bond{one}")), "{v:#?}");
        assert!(has(&v, &format!("ip link set eth1 master bond{one}")));
        let ids: Vec<&String> = v.iter().filter(|l| l.contains("ad_actor_system")).collect();
        assert_eq!(ids.len(), 2, "{v:#?}");
        let tail = |l: &str| l[l.find("ad_actor_system").unwrap()..].to_string();
        assert_eq!(tail(ids[0]), tail(ids[1]));
        assert_eq!(
            v.iter()
                .filter(|l| l.ends_with("type bridge_slave learning off fdb_flush"))
                .count(),
            2,
            "{v:#?}"
        );
        assert!(has(&v, "iifname . oifname @up counter drop"));
        assert!(has(&v, "natlabb-mlag-watch"));
        assert!(has(&v, &format!("ip link set nlbond{two}b master")));
        assert_eq!(
            v.iter()
                .filter(|l| l.ends_with(&format!("10.0.0.1/24 dev bond{one}")))
                .count(),
            1
        );
        let down = lines(&teardown_plan(&t));
        assert!(has(&down, "natlabb-mlag-stop"));
        assert!(has(&down, "delete table bridge natlabb_mlag_"));
        assert!(has(&down, &format!("ip link del nlbond{two}b")));

        // Aktiv/reserv: bara servern har ett bond, switcharna vanliga portar.
        let backup = mlag_topo(BondMode::ActiveBackup);
        let v = lines(&build_plan(&backup, &PlanOptions::default()));
        assert_eq!(v.iter().filter(|l| l.contains("type bond mode")).count(), 1);
        // Inget filter, men en vakt på den ena switchen: den stänger när kabeln
        // mellan dem går av.
        assert_eq!(
            v.iter().filter(|l| l.contains("natlabb-mlag-watch")).count(),
            1,
            "{v:#?}"
        );
        assert!(
            !has(&v, "natlabb_mlag_") || !has(&v, "add table bridge"),
            "{v:#?}"
        );
        // Båda switcharnas portar mot servern läggs i sina bryggor.
        for l in &backup.links[..2] {
            let sw = &backup.node(l.b.node).unwrap().name;
            let port = backup.placement(&l.b, &l.a).unwrap().ifname;
            assert!(v.contains(&format!("ip link set {port} master {sw}")), "{v:#?}");
        }
        // Byte av läge river filtret och vakterna.
        let v = lines(&diff_plan(&t, &backup, &PlanOptions::default()));
        assert!(has(&v, "natlabb-mlag-stop"), "{v:#?}");
        assert!(has(&v, "delete table bridge natlabb_mlag_"), "{v:#?}");
        // Ändras kabeln mellan switcharna byggs filtret om.
        let mut moved = t.clone();
        moved.links[2].netem = netem(5);
        moved.links[2].a.iface.mtu = Some(1400);
        let v = lines(&diff_plan(&t, &moved, &PlanOptions::default()));
        assert!(has(&v, "natlabb-mlag-watch"), "{v:#?}");
    }

    #[test]
    fn mlag_lacp_med_open_vswitch_byggs_och_rivs() {
        let mut t = mlag_topo(BondMode::Lacp);
        for n in &mut t.nodes {
            if n.kind == NodeKind::Switch {
                n.kind = NodeKind::OvsSwitch;
            }
        }
        let has = |v: &[String], x: &str| v.iter().any(|l| l.contains(x));
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        // En kabel per switch: en vanlig port med LACP.
        for x in [
            "ovs-vsctl --may-exist add-port br1",
            "other_config:lacp-system-priority=65535",
            "lacp=active",
            "other_config:lacp-system-id=02:4e:4c:",
            "other_config:lacp-aggregation-key=",
            "add table netdev natlabb_mlag_",
            "netdev/natlabb_mlag_",
            "address 02:4e:48:",
            "fdb,",
        ] {
            assert!(has(&v, x), "{x}: {v:#?}");
        }
        assert!(!has(&v, "type bridge_slave learning off"), "{v:#?}");
        let down = lines(&teardown_plan(&t));
        assert!(has(&down, "delete table netdev natlabb_mlag_"));
        for p in [build_plan(&t, &PlanOptions::default()), teardown_plan(&t)] {
            for c in p.cmds() {
                crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
            }
        }
    }

    #[test]
    fn netem_satts_pa_bada_andarna_och_efter_porten() {
        let (mut t, _, a, _) = dt_base();
        let l = t.links.iter().position(|l| l.b.node == a).unwrap();
        t.links[l].netem = netem(20);
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        let port = pos(&v, "ovs-vsctl --may-exist add-port dt-sw v-dt-a");
        assert!(pos(&v, "tc qdisc replace dev v-dt-a root netem delay 20ms") > port);
        assert!(v.contains(&"ip netns exec dt-a tc qdisc replace dev eth0 root netem delay 20ms".into()));
        assert_eq!(v.iter().filter(|x| x.contains("netem")).count(), 2);
        // Utan sch_netem i kärnan hoppas de över.
        let opts = PlanOptions {
            no_netem: true,
            ..PlanOptions::default()
        };
        assert!(!lines(&build_plan(&t, &opts)).iter().any(|x| x.contains("netem")));
        // Rivningen tar kabeln, och kön försvinner med den.
        assert!(!lines(&teardown_plan(&t)).iter().any(|x| x.contains("qdisc")));
    }

    #[test]
    fn netem_andras_utan_att_bygga_om_kabeln() {
        let (mut old, _, a, _) = dt_base();
        let l = old.links.iter().position(|l| l.b.node == a).unwrap();
        old.links[l].netem = netem(20);
        let mut new = old.clone();
        new.links[l].netem = netem(50);
        let p = diff_plan(&old, &new, &PlanOptions::default());
        assert_eq!(
            lines(&p),
            [
                "tc qdisc replace dev v-dt-a root netem delay 50ms",
                "ip netns exec dt-a tc qdisc replace dev eth0 root netem delay 50ms"
            ]
        );
        let c = p.cmds().next().unwrap();
        assert_eq!(c.effect, Effect::Change);
        assert_eq!(
            cmd_line(c.undo.as_ref().unwrap()),
            "tc qdisc replace dev v-dt-a root netem delay 20ms"
        );
        // Borttaget: kön tas bort, och ångra sätter tillbaka den.
        new.links[l].netem = None;
        let p = diff_plan(&old, &new, &PlanOptions::default());
        assert_eq!(lines(&p)[0], "tc qdisc del dev v-dt-a root");
        assert_eq!(p.cmds().count(), 2);
        // Tillagt: ångra tar bort den.
        let p = diff_plan(&new, &old, &PlanOptions::default());
        assert_eq!(
            cmd_line(p.cmds().next().unwrap().undo.as_ref().unwrap()),
            "tc qdisc del dev v-dt-a root"
        );
        // Alla värden 0 är samma som inga.
        let mut zero = new.clone();
        zero.links[l].netem = netem(0);
        assert!(diff_plan(&new, &zero, &PlanOptions::default()).steps.is_empty());
    }

    #[test]
    fn netem_pa_vm_bara_mot_den_och_aldrig_pa_befintliga_kort() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "sw0");
        let vm = named(&mut t, NodeKind::Vm, "vm1");
        let ex = named(&mut t, NodeKind::External, "virbr0");
        for n in [vm, ex] {
            let l = t.add_link(sw, n);
            t.link_mut(l).unwrap().netem = netem(10);
        }
        let v: Vec<String> = lines(&build_plan(&t, &PlanOptions::default()))
            .into_iter()
            .filter(|x| x.contains("qdisc"))
            .collect();
        assert_eq!(v, ["tc qdisc replace dev tap-vm1 root netem delay 10ms"]);
    }

    #[test]
    fn diff_ta_bort_dator() {
        let (old, _, _, b) = dt_base();
        let mut new = old.clone();
        new.remove_node(b);
        let v = dp(&old, &new);
        assert!(v.contains(&"ip netns del dt-b".to_string()));
        assert!(v.contains(&"ovs-vsctl --if-exists del-port dt-sw v-dt-b".to_string()));
        assert!(!v.iter().any(|x| x.contains("dt-a")
            || x.contains("del-br")
            || x.contains(" add ")
            || x.contains("add-")));
    }

    #[test]
    fn diff_byt_namn_pa_switch() {
        let (old, sw, ..) = dt_base();
        let mut new = old.clone();
        new.node_mut(sw).unwrap().name = "dt-sx".into();
        let v = dp(&old, &new);
        assert!(v.contains(&"ovs-vsctl --if-exists del-br dt-sw".to_string()));
        assert!(v.contains(&"ovs-vsctl --may-exist add-br dt-sx".to_string()));
        assert!(
            v.contains(&"ip link del v-dt-a".to_string()) && v.contains(&"ip link del v-dt-b".to_string())
        );
        assert!(
            !v.iter()
                .any(|x| x.contains("netns del") || x.contains("netns add"))
        );
        assert!(v.contains(&"ovs-vsctl --may-exist add-port dt-sx v-dt-a".to_string()));
        for pc in ["dt-a", "dt-b"] {
            assert!(v.contains(&format!(
                "ip netns exec {pc} ip route replace default via 10.77.0.254 proto static"
            )));
        }
    }

    /// Verklig körning som root: `NATLABB_REAL=1 cargo test --lib plan -- --ignored --test-threads=1`.
    #[test]
    #[ignore]
    fn verklig_inkrementell_koming() {
        use std::process::Command;
        if std::env::var("NATLABB_REAL").is_err() {
            return;
        }
        fn run(argv: &[String]) -> bool {
            Command::new(&argv[0])
                .args(&argv[1..])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
        fn sh(a: &[&str]) -> bool {
            run(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        }
        fn netns() -> String {
            String::from_utf8_lossy(
                &Command::new("ip")
                    .args(["netns", "list"])
                    .output()
                    .unwrap()
                    .stdout,
            )
            .to_string()
        }
        struct Sweep;
        impl Drop for Sweep {
            fn drop(&mut self) {
                for ns in ["dt-a", "dt-b", "dt-c"] {
                    sh(&["ip", "netns", "del", ns]);
                }
                for br in ["dt-sw", "dt-sx"] {
                    sh(&["ovs-vsctl", "--if-exists", "del-br", br]);
                }
            }
        }
        let _sweep = Sweep;
        let opts = PlanOptions::detect(None);
        let apply = |old: &Topology, new: &Topology| {
            let p = diff_plan(old, new, &opts);
            for c in p.cmds() {
                let ok = run(&c.argv);
                assert!(ok || c.ignore_error, "misslyckades: {}", cmd_line(&c.argv));
            }
        };
        let ping = |ns: &str, to: &str| sh(&["ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "2", to]);

        let t0 = Topology::default();
        let (t1, sw, a, b) = dt_base();
        apply(&t0, &t1);
        assert!(netns().contains("dt-a") && netns().contains("dt-b"));
        assert!(ping("dt-a", "10.77.0.2"), "steg 1: a -> b");

        let mut t2 = t1.clone();
        let i = t2.links.iter().position(|l| l.b.node == b).unwrap();
        t2.links[i].b.iface.addrs = vec!["10.77.0.3/24".into()];
        apply(&t1, &t2);
        assert!(ping("dt-a", "10.77.0.3"), "steg 2: ny adress");

        let mut t3 = t2.clone();
        let c = named(&mut t3, NodeKind::Pc, "dt-c");
        let l = t3.add_link(sw, c);
        t3.link_mut(l).unwrap().b.iface.addrs = vec!["10.77.0.4/24".into()];
        apply(&t2, &t3);
        assert!(
            ping("dt-a", "10.77.0.4") && ping("dt-c", "10.77.0.1"),
            "steg 3: tredje datorn"
        );
        assert!(ping("dt-a", "10.77.0.3"), "steg 3: b lever kvar");

        let mut t4 = t3.clone();
        t4.remove_node(b);
        apply(&t3, &t4);
        assert!(!netns().contains("dt-b"), "steg 4: dt-b borta");
        assert!(ping("dt-a", "10.77.0.4"), "steg 4");

        let mut t5 = t4.clone();
        t5.node_mut(sw).unwrap().name = "dt-sx".into();
        // Portnamnen följer inte med automatiskt; behåll dem.
        apply(&t4, &t5);
        assert!(ping("dt-a", "10.77.0.4"), "steg 5: omdöpt switch");
        let _ = a;

        apply(&t5, &t0);
        assert!(!netns().contains("dt-"), "efter nedrivning: {}", netns());
    }

    // ---- DHCP ----

    /// r1 med server på eth0 (pool 192.168.10.100–110) och dator `pc` med klient.
    fn dhcp_topo() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "dt-sw");
        let r = named(&mut t, NodeKind::Router, "dt-r");
        let pc = named(&mut t, NodeKind::Pc, "dt-pc");
        let l1 = t.add_link(sw, r);
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["192.168.10.1/24".into()];
        let l2 = t.add_link(sw, pc);
        t.link_mut(l2).unwrap().b.iface.dhcp = true;
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["10.9.9.9/24".into()];
        t.node_mut(r).unwrap().ns.dhcp_servers = vec![crate::model::DhcpServer {
            iface: "eth0".into(),
            pool_start: "192.168.10.100".into(),
            pool_end: "192.168.10.110".into(),
            gateway: "192.168.10.1".into(),
            dns: vec!["9.9.9.9".into()],
            lease_secs: 0,
            pxe: None,
        }];
        (t, r, pc)
    }

    /// Stoppet av klienten i `dt-pc`, vilken klient den här datorn än har.
    fn is_client_stop(line: &str) -> bool {
        if client() == dhcp::Client::Dhclient {
            line.contains(dhclient::STOP_NAME) && line.contains("/run/dhclient-natlabb-dt-pc.eth0.pid")
        } else {
            line == format!("pkill -F {}", dhcp::client_paths("dt-pc", "eth0").0)
        }
    }

    fn client() -> dhcp::Client {
        dhcp::installed_client().unwrap_or(dhcp::Client::Dhclient)
    }

    #[test]
    fn dhcp_bygg() {
        let (t, _, _) = dhcp_topo();
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        // Klienten får ingen statisk adress.
        assert!(!v.iter().any(|x| x.contains("10.9.9.9")));
        assert!(v.contains(&"ip netns exec dt-r ip addr add 192.168.10.1/24 dev eth0".to_string()));
        let last = p.steps.last().unwrap();
        assert_eq!(last.title, "DHCP");
        let l = lines(&Plan {
            steps: vec![last.clone()],
            ..Default::default()
        });
        assert!(l[0].starts_with("sh -c "), "{l:?}");
        assert!(l[1].starts_with("ip netns exec dt-r dnsmasq --port=0 "));
        assert!(l[1].contains("--dhcp-range=set:n0,192.168.10.100,192.168.10.110,255.255.255.0,3600s"));
        assert!(l[1].contains("--dhcp-option=tag:n0,3,192.168.10.1"));
        let c = cmd_line(&dhcp::client_argv(client(), "dt-pc", "eth0"));
        assert_eq!(l.last().unwrap(), &format!("ip netns exec dt-pc {c}"));
        // Med dhclient startas hjälpslingan först.
        if client() == dhcp::Client::Dhclient {
            assert!(l[2].contains(dhclient::APPLY_NAME), "{l:?}");
            assert_eq!(l.len(), 4);
        }
        // Skriptet visas som en heredoc, inte som en lång citerad sträng.
        let sh = to_shell_script(
            &Plan {
                steps: vec![last.clone()],
                ..Default::default()
            },
            false,
        );
        assert!(
            sh.contains("sh <<'NATLABB_SH'\nmkdir -p /run/natlabb/dhcp && cat >"),
            "{sh}"
        );
        assert!(sh.contains("\nNATLABB_SH\n"));
    }

    #[test]
    fn dhcp_rela() {
        let (mut t, r, _) = dhcp_topo();
        t.node_mut(r).unwrap().ns.dhcp_servers.clear();
        t.node_mut(r).unwrap().ns.dhcp_relay = Some(crate::model::DhcpRelay {
            ifaces: vec!["eth0".into()],
            server: "10.0.0.2".into(),
        });
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        assert!(v.iter().any(|x| x.starts_with("ip netns exec dt-r dnsmasq ")
            && x.contains("--dhcp-relay=192.168.10.1,10.0.0.2")));
        // Pool utanför gränssnittets nät får /24.
        let (mut t2, r2, _) = dhcp_topo();
        t2.node_mut(r2).unwrap().ns.dhcp_servers[0].pool_start = "172.16.5.10".into();
        t2.node_mut(r2).unwrap().ns.dhcp_servers[0].pool_end = "172.16.5.20".into();
        let v = lines(&build_plan(&t2, &PlanOptions::default()));
        assert!(
            v.iter()
                .any(|x| x.contains("--dhcp-range=set:n0,172.16.5.10,172.16.5.20,255.255.255.0,3600s"))
        );
    }

    #[test]
    fn dhcp_rutter_ar_statiska() {
        let (mut t, _, pc) = dhcp_topo();
        let n = t.node_mut(pc).unwrap();
        n.ns.gateway = "10.9.9.1".into();
        n.ns.routes = vec![crate::model::Route {
            dest: "172.16.0.0/16".into(),
            via: "10.9.9.2".into(),
            dev: String::new(),
            vrf: String::new(),
        }];
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        assert!(
            v.contains(&"ip netns exec dt-pc ip route add default via 10.9.9.1 proto static".to_string())
        );
        assert!(v.contains(
            &"ip netns exec dt-pc ip route add 172.16.0.0/16 via 10.9.9.2 proto static".to_string()
        ));
    }

    #[test]
    fn dhcp_teardown_stoppar_forst() {
        let (t, _, _) = dhcp_topo();
        let p = teardown_plan(&t);
        assert_eq!(p.steps[0].title, "DHCP");
        assert!(p.cmds().all(|c| c.ignore_error));
        let v = lines(&p);
        let first_ns = v.iter().position(|x| x.starts_with("ip netns del")).unwrap();
        let stop_srv = v
            .iter()
            .position(|x| x == "pkill -9 -F /run/natlabb/dhcp/dt-r.pid")
            .unwrap();
        let stop_cli = v.iter().position(|x| is_client_stop(x)).unwrap();
        assert!(stop_srv < first_ns && stop_cli < first_ns);
        assert!(v.contains(&"rm -rf /run/natlabb/dhcp".to_string()));
        assert!(v.contains(&"rmdir /run/natlabb".to_string()));
        // Utan DHCP finns inget DHCP-steg.
        let (mut t2, r, pc) = dhcp_topo();
        t2.node_mut(r).unwrap().ns.dhcp_servers.clear();
        for l in &mut t2.links {
            l.a.iface.dhcp = false;
            l.b.iface.dhcp = false;
        }
        let _ = pc;
        assert!(teardown_plan(&t2).steps.iter().all(|s| s.title != "DHCP"));
        assert!(
            build_plan(&t2, &PlanOptions::default())
                .steps
                .iter()
                .all(|s| s.title != "DHCP")
        );
    }

    #[test]
    fn dhcp_diff_startar_bara_om_processerna() {
        let (old, r, _) = dhcp_topo();
        let mut new = old.clone();
        new.node_mut(r).unwrap().ns.dhcp_servers[0].pool_end = "192.168.10.120".into();
        let v = dp(&old, &new);
        // Servern stoppas och startas om; ingenting annat rörs.
        assert!(v.contains(&"pkill -9 -F /run/natlabb/dhcp/dt-r.pid".to_string()));
        assert!(
            v.iter()
                .any(|x| x.starts_with("ip netns exec dt-r dnsmasq ") && x.contains("192.168.10.120"))
        );
        assert!(!v.iter().any(|x| x.contains("netns add")
            || x.contains("netns del")
            || x.contains("link add")
            || x.starts_with("ip netns exec dt-pc")));
        assert!(!v.contains(&"rm -rf /run/natlabb/dhcp".to_string()));
        // Samma topologi: ingenting.
        assert!(dp(&old, &old).is_empty());
        // Kabeln till klienten byts: klienten startas om, servern lämnas.
        let mut new2 = old.clone();
        new2.links[1].b.iface.mtu = Some(1400);
        let v = dp(&old, &new2);
        assert!(v.iter().any(|x| is_client_stop(x)));
        assert!(!v.iter().any(|x| x.contains("dt-r.pid")));
        let c = cmd_line(&dhcp::client_argv(client(), "dt-pc", "eth0"));
        assert!(v.contains(&format!("ip netns exec dt-pc {c}")));
        // Tomt till nät och nät till tomt ger samma som bygg och rivning.
        let e = Topology::default();
        let o = PlanOptions::default();
        assert_eq!(diff_plan(&e, &old, &o), build_plan(&old, &o));
        assert_eq!(diff_plan(&old, &e, &o).steps, teardown_plan(&old).steps);
    }

    /// Två nya containrar (en Docker, en Podman) och en befintlig, på en switch.
    fn ct_topo() -> Topology {
        use crate::model::Engine;
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "br0");
        let c1 = named(&mut t, NodeKind::Container, "ct1");
        let c2 = named(&mut t, NodeKind::Container, "ct2");
        let ex = named(&mut t, NodeKind::Container, "ct3");
        t.node_mut(c1).unwrap().container.image = "alpine:latest".into();
        t.node_mut(c1).unwrap().container.command = vec!["sleep".into(), "600".into()];
        t.node_mut(c2).unwrap().container.engine = Engine::Podman;
        t.node_mut(c2).unwrap().container.image = "nginx:alpine".into();
        {
            let n = t.node_mut(ex).unwrap();
            n.container.existing = true;
            n.container.name = "webb".into();
            n.container.image.clear();
        }
        for (i, c) in [c1, c2, ex].into_iter().enumerate() {
            let l = t.add_link(sw, c);
            let e = end(&mut t, l, c);
            e.addrs = vec![format!("10.0.50.{}/24", i + 1)];
        }
        t.node_mut(c1).unwrap().ns.gateway = "10.0.50.254".into();
        t
    }

    fn end(t: &mut Topology, l: LinkId, n: NodeId) -> &mut Iface {
        let l = t.link_mut(l).unwrap();
        if l.a.node == n {
            &mut l.a.iface
        } else {
            &mut l.b.iface
        }
    }

    fn pos(v: &[String], needle: &str) -> usize {
        v.iter()
            .position(|x| x.contains(needle))
            .unwrap_or_else(|| panic!("saknar {needle}: {v:#?}"))
    }

    #[test]
    fn container_bygg_ordning_och_inga_netns_add() {
        let t = ct_topo();
        let opts = PlanOptions {
            mark: Some("lab1".into()),
            ..Default::default()
        };
        let p = build_plan(&t, &opts);
        let v = lines(&p);
        assert!(!v.iter().any(|x| x.starts_with("ip netns add")), "{v:#?}");
        let pull1 = pos(&v, "natlabb-ct-pull docker alpine:latest");
        let run1 = v
            .iter()
            .position(|x| x.starts_with("docker run -d -i -t --name ct1 --hostname ct1 --network none --label natlabb=lab1 --cap-add NET_ADMIN --cap-add NET_RAW alpine:latest sleep 600"))
            .unwrap_or_else(|| panic!("{v:#?}"));
        let run2 = pos(
            &v,
            "podman run -d -i -t --name ct2 --hostname ct2 --network none --label natlabb=lab1 --cap-add NET_ADMIN --cap-add NET_RAW nginx:alpine",
        );
        let at1 = pos(&v, "natlabb-ct-attach docker ct1 ct1");
        let at2 = pos(&v, "natlabb-ct-attach podman ct2 ct2");
        // Den befintliga containern heter `webb` hos motorn men `ct3` i labbet.
        let at3 = pos(&v, "natlabb-ct-attach docker ct3 webb");
        assert!(pull1 < run1 && run1 < run2 && run2 < at1 && at1 < at2 && at2 < at3);
        // Befintliga containrar skapas och hämtas inte.
        assert!(
            !v.iter()
                .any(|x| x.contains("pull docker webb") || x.contains("--name webb"))
        );
        assert_eq!(v.iter().filter(|x| x.contains("natlabb-ct-pull")).count(), 2);
        // Allt annat som för en dator, i containerns namnrymd.
        assert!(v.contains(&"ip netns exec ct1 ip link set lo up".to_string()));
        assert!(v.contains(&"ip netns exec ct1 ip addr add 10.0.50.1/24 dev eth0".to_string()));
        assert!(
            v.contains(&"ip netns exec ct1 ip route add default via 10.0.50.254 proto static".to_string())
        );
        // Märkningen av namnrymden finns kvar.
        assert!(v.contains(&"ip netns exec ct3 ip link set dev lo alias lab1".to_string()));
        // Utan märke heter etiketten natlabb=natlabb.
        let v = lines(&build_plan(&t, &PlanOptions::default()));
        assert!(v.iter().any(|x| x.contains("--label natlabb=natlabb ")));
    }

    #[test]
    fn container_riv_tar_veth_fore_netns_del_och_bara_egna() {
        let t = ct_topo();
        let p = teardown_plan(&t);
        let v = lines(&p);
        for ns in ["ct1", "ct2", "ct3"] {
            let veth = pos(&v, &format!("ip netns exec {ns} ip link del eth0"));
            let del = pos(&v, &format!("ip netns del {ns}"));
            assert!(veth < del, "{ns}: {v:#?}");
        }
        let rm: Vec<_> = v.iter().filter(|x| x.contains("natlabb-ct-rm")).collect();
        assert_eq!(rm.len(), 2, "{v:#?}");
        assert!(rm.iter().any(|x| x.ends_with("natlabb-ct-rm docker ct1")));
        assert!(rm.iter().any(|x| x.ends_with("natlabb-ct-rm podman ct2")));
        // Borttagningen kommer efter att namnrymderna kopplats ur, och den befintliga rörs aldrig.
        assert!(pos(&v, "ip netns del ct3") < pos(&v, "natlabb-ct-rm"));
        assert!(!v.iter().any(|x| x.contains("webb") && x.contains("rm")));
        assert!(p.cmds().all(|c| c.ignore_error));
    }

    #[test]
    fn container_annotering_undo_och_resurser() {
        let t = ct_topo();
        let p = build_plan(&t, &PlanOptions::default());
        let run = p
            .cmds()
            .find(|c| c.argv.get(1).map(String::as_str) == Some("run") && c.argv.contains(&"ct1".to_string()))
            .unwrap();
        assert_eq!(run.res, Some(Resource::new(ResKind::Container, "ct1", None)));
        assert_eq!(run.effect, Effect::Create);
        assert_eq!(
            run.undo.as_deref(),
            Some(crate::container::rm_argv(crate::model::Engine::Docker, "ct1").as_slice())
        );
        let at = p
            .cmds()
            .find(|c| cmd_line(&c.argv).contains("natlabb-ct-attach docker ct3"))
            .unwrap();
        assert_eq!(at.res, Some(Resource::new(ResKind::Namespace, "ct3", None)));
        assert_eq!(
            at.undo,
            Some(["ip", "netns", "del", "ct3"].map(String::from).to_vec())
        );
        // Namnrymden räknas inte som skapad av planen: veth-paret får ett eget ångra-kommando
        // (annars blir änden kvar i switchen när containern lever vidare).
        let veth = p
            .cmds()
            .find(|c| cmd_line(&c.argv).starts_with("ip link add name v-ct3"))
            .or_else(|| {
                p.cmds()
                    .find(|c| cmd_line(&c.argv).contains("peer name eth0 netns ct3"))
            })
            .unwrap();
        assert!(veth.undo.is_some(), "{:?}", veth.argv);
    }

    fn tjanste_topo() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "ts-sw");
        let pc = named(&mut t, NodeKind::Pc, "ts-web");
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().b.iface.name = "eth0".into();
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.55.0.1/24".into()];
        t.node_mut(pc).unwrap().ns.services = vec![crate::model::Service::default()];
        (t, pc)
    }

    #[test]
    fn tjanster_startar_efter_adresserna() {
        let (t, _) = tjanste_topo();
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        assert!(pos("ip addr add 10.55.0.1/24 dev eth0") < pos(" nginx "));
        // Konfigurationen och startsidan skrivs före starten.
        assert!(pos("natlabb-service") < pos(" nginx "));
        assert!(v[pos(" nginx ")].starts_with("ip netns exec ts-web nginx -c "));
        assert!(v[pos(" nginx ")].contains("/run/natlabb/svc/ts-web/s0/service.conf"));
        // Det sista steget är tjänsterna.
        assert_eq!(p.steps.last().unwrap().title, "Tjänster");
        // Starten har ett ångra-kommando, och skriptet ett som tar bort filerna.
        let start = p.cmds().find(|c| c.argv.iter().any(|a| a == "nginx")).unwrap();
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
        assert_eq!(
            start.undo.as_deref(),
            Some(&["pkill", "-F", "/run/natlabb/svc/ts-web/s0/service.pid"].map(String::from)[..])
        );
        let setup = p.cmds().find(|c| c.argv[0] == "sh").unwrap();
        assert_eq!(setup.res.as_ref().unwrap().kind, ResKind::File);
        assert_eq!(
            setup.undo.as_deref(),
            Some(&["rm", "-rf", "/run/natlabb/svc/ts-web/s0"].map(String::from)[..])
        );
    }

    #[test]
    fn en_andrad_epostdoman_skriver_om_de_andra_servrarna() {
        if !crate::mail::installed() {
            return;
        }
        let tpl = crate::templates::all()
            .into_iter()
            .find(|t| t.id == "epost")
            .unwrap();
        let old = (tpl.build)();
        let v = lines(&build_plan(&old, &PlanOptions::default()));
        assert_eq!(
            v.iter().filter(|x| x.contains(crate::mail::START_NAME)).count(),
            2,
            "{v:?}"
        );
        let id = old.nodes.iter().find(|n| n.name == "mail2").unwrap().id;
        let starts = |new: &Topology| {
            lines(&diff_plan(&old, new, &PlanOptions::default()))
                .iter()
                .filter(|x| x.contains(crate::mail::START_NAME))
                .count()
        };
        // Ett nytt lösenord startar bara om den egna servern, en ny domän båda.
        let mut new = old.clone();
        new.node_mut(id).unwrap().ns.services[0].accounts[0].password = "annat".into();
        assert_eq!(starts(&new), 1);
        new.node_mut(id).unwrap().ns.services[0].mail_domain = "vast.lab".into();
        assert_eq!(starts(&new), 2);
    }

    #[test]
    fn databasservern_skrivs_och_startas() {
        if crate::postgres::bin_dir().is_none() {
            return;
        }
        let (mut t, pc) = tjanste_topo();
        t.node_mut(pc).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Database,
            engine: crate::model::ServiceEngine::Postgres,
            ..crate::model::Service::default()
        }];
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        assert!(pos("natlabb-postgres") < pos("natlabb-postgres-start"));
        assert!(v[pos("natlabb-postgres-start")].starts_with("ip netns exec ts-web sh -c "));
        // Startskriptet skriver pid-filen och har ett ångra-kommando.
        let start = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::postgres::START_NAME))
            .unwrap();
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
        assert_eq!(
            start.undo.as_deref(),
            Some(&["pkill", "-F", "/run/natlabb/svc/ts-web/s0/service.pid"].map(String::from)[..])
        );
        let setup = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::postgres::SETUP_NAME))
            .unwrap();
        assert_eq!(setup.res.as_ref().unwrap().kind, ResKind::File);
        // Nedrivningen stoppar servern och tar bort katalogen.
        let down = teardown_plan(&t);
        let d = lines(&down);
        assert!(d.iter().any(|x| x.contains(crate::postgres::STOP_NAME)));
        assert!(d.iter().any(|x| x.as_str() == "rm -rf /run/natlabb/svc/ts-web"));
    }

    #[test]
    fn proxyservern_skrivs_och_startas() {
        let (mut t, pc) = tjanste_topo();
        t.node_mut(pc).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Proxy,
            engine: crate::model::ServiceEngine::Tinyproxy,
            allowed_networks: vec!["10.55.0.0/24".into()],
            blocked_domains: vec!["exempel.se".into()],
            ..crate::model::Service::default()
        }];
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        // Filerna skrivs före starten, och starten körs i nodens namnrymd.
        assert!(pos("natlabb-proxy") < pos("natlabb-proxy-start"));
        assert!(v[pos("natlabb-proxy-start")].starts_with("ip netns exec ts-web sh -c "));
        assert!(v[pos("natlabb-proxy-start")].ends_with(" tinyproxy"));
        // Starten har ett ångra-kommando, och skriptet ett som tar bort filerna.
        let start = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::proxy::START_NAME))
            .unwrap();
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
        assert_eq!(
            start.undo.as_deref(),
            Some(&["pkill", "-F", "/run/natlabb/svc/ts-web/s0/service.pid"].map(String::from)[..])
        );
        let setup = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::proxy::SETUP_NAME))
            .unwrap();
        assert_eq!(setup.res.as_ref().unwrap().kind, ResKind::File);
        assert_eq!(
            setup.undo.as_deref(),
            Some(&["rm", "-rf", "/run/natlabb/svc/ts-web/s0"].map(String::from)[..])
        );
        // Nedrivningen stoppar proxyn och tar bort katalogen.
        let down = teardown_plan(&t);
        let d = lines(&down);
        assert!(d.iter().any(|x| x.contains(crate::services::STOP_NAME)));
        assert!(d.iter().any(|x| x.as_str() == "rm -rf /run/natlabb/svc/ts-web"));
    }

    /// Två VPN-gateways med en kabel mellan sig (tunneln).
    fn vpn_topo() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let gw1 = named(&mut t, NodeKind::Router, "vpn-gw1");
        let gw2 = named(&mut t, NodeKind::Router, "vpn-gw2");
        for (id, addr, net) in [
            (gw1, "10.99.0.1/24", "10.20.0.0/24"),
            (gw2, "10.99.0.2/24", "10.21.0.0/24"),
        ] {
            t.node_mut(id).unwrap().ns.forwarding = true;
            t.node_mut(id).unwrap().ns.services = vec![crate::model::Service {
                kind: crate::model::ServiceKind::Vpn,
                engine: crate::model::ServiceEngine::Wireguard,
                vpn_address: addr.into(),
                vpn_networks: vec![net.into()],
                ..crate::model::Service::default()
            }];
        }
        let l = t.add_link(gw1, gw2);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = "eth1".into();
        link.a.iface.addrs = vec!["10.98.0.1/24".into()];
        link.b.iface.name = "eth1".into();
        link.b.iface.addrs = vec!["10.98.0.2/24".into()];
        (t, gw1, gw2)
    }

    #[test]
    fn vpn_tunneln_skrivs_och_startas() {
        if crate::deps::find_in_path("wg").is_none() {
            return;
        }
        let (t, _, _) = vpn_topo();
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        // Nycklarna och konfigurationen skrivs före starten, och starten körs i
        // nodens namnrymd med `wg-quick`.
        assert!(pos("natlabb-vpn") < pos("wg-quick up"));
        assert!(
            v[pos("wg-quick up")]
                .starts_with("ip netns exec vpn-gw1 wg-quick up /run/natlabb/svc/vpn-gw1/s0/wg0.conf")
        );
        let start = p.cmds().find(|c| c.argv.iter().any(|a| a == "wg-quick")).unwrap();
        // `wg-quick up` skapar gatewayns gränssnitt. Namnrymden skapas av
        // samma plan, så det behövs ingen egen ångring här.
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Link);
        assert_eq!(start.res.as_ref().unwrap().name, "wg0");
        assert!(start.undo.is_none());
        // Den andra sidans nyckel, tunneladress och nät finns i konfigurationen.
        let setup = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::vpn::SETUP_NAME))
            .unwrap();
        assert_eq!(setup.res.as_ref().unwrap().kind, ResKind::File);
        assert_eq!(
            setup.undo.as_deref(),
            Some(&["rm", "-rf", "/run/natlabb/svc/vpn-gw1/s0"].map(String::from)[..])
        );
        // Nedrivningen stoppar tunneln före namnrymden och tar bort filen.
        let down = teardown_plan(&t);
        let d = lines(&down);
        let stop = d.iter().position(|x| x.contains("wg-quick down")).unwrap();
        let del = d.iter().position(|x| x == "ip netns del vpn-gw1").unwrap();
        assert!(stop < del);
        assert!(d.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw1")));
    }

    #[test]
    fn andrad_vpn_skriver_om_bada_sidorna() {
        if crate::deps::find_in_path("wg").is_none() {
            return;
        }
        let (old, gw1, _) = vpn_topo();
        let mut new = old.clone();
        // En ny tunneladress på den ena sidan: båda sidorna får nya nycklar
        // och måste därför skrivas om.
        new.node_mut(gw1).unwrap().ns.services[0].vpn_address = "10.99.0.3/24".into();
        let p = diff_plan(&old, &new, &PlanOptions::default());
        let v = lines(&p);
        // Båda katalogerna rivs och skrivs om.
        assert!(v.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw1")));
        assert!(v.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw2")));
        assert!(v.iter().filter(|x| x.contains("wg-quick up")).count() == 2);
    }

    /// Samma topologi som `vpn_topo`, men med OpenVPN (delad nyckel).
    fn openvpn_topo() -> (Topology, NodeId, NodeId) {
        let (mut t, gw1, gw2) = vpn_topo();
        for id in [gw1, gw2] {
            t.node_mut(id).unwrap().ns.services[0].engine = crate::model::ServiceEngine::Openvpn;
        }
        (t, gw1, gw2)
    }

    #[test]
    fn openvpn_tunneln_skrivs_och_startas() {
        let (t, _, _) = openvpn_topo();
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        // Nyckeln och konfigurationen skrivs före starten, och starten körs i
        // nodens namnrymd.
        assert!(pos("natlabb-openvpn") < pos("natlabb-openvpn-start"));
        assert!(v[pos("natlabb-openvpn-start")].starts_with("ip netns exec vpn-gw1 sh -c"));
        assert!(v.iter().any(|x| x.contains("/run/natlabb/svc/vpn-gw2/s0")));
        // Båda sidorna skriver samma delade nyckel, och var sin konfiguration.
        let setups: Vec<_> = p
            .cmds()
            .filter(|c| c.argv.iter().any(|a| a == crate::vpn::OPENVPN_SETUP_NAME))
            .collect();
        assert_eq!(setups.len(), 2);
        assert_eq!(setups[0].argv[5], setups[1].argv[5]);
        assert_ne!(setups[0].argv[6], setups[1].argv[6]);
        // Skriptet skriver filerna, och ångringen tar bort katalogen.
        assert_eq!(setups[0].res.as_ref().unwrap().kind, ResKind::File);
        assert_eq!(
            setups[0].undo.as_deref(),
            Some(&["rm", "-rf", "/run/natlabb/svc/vpn-gw1/s0"].map(String::from)[..])
        );
        // Starten kan ångras med `pkill -F` mot pid-filen.
        let start = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::vpn::OPENVPN_START_NAME))
            .unwrap();
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
        assert_eq!(
            start.undo.as_deref(),
            Some(&["pkill", "-F", "/run/natlabb/svc/vpn-gw1/s0/service.pid"].map(String::from)[..])
        );
        // Nedrivningen stoppar tjänsten före namnrymden och tar bort filerna.
        let down = teardown_plan(&t);
        let d = lines(&down);
        let stop = d
            .iter()
            .position(|x| x.contains(crate::services::STOP_NAME))
            .unwrap();
        let del = d.iter().position(|x| x == "ip netns del vpn-gw1").unwrap();
        assert!(stop < del);
        assert!(d.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw1")));
    }

    /// Samma topologi som `vpn_topo`, men med IPsec (förhandsdelad nyckel).
    fn ipsec_topo() -> (Topology, NodeId, NodeId) {
        let (mut t, gw1, gw2) = vpn_topo();
        for id in [gw1, gw2] {
            let s = &mut t.node_mut(id).unwrap().ns.services[0];
            s.engine = crate::model::ServiceEngine::Strongswan;
            s.vpn_address.clear();
        }
        (t, gw1, gw2)
    }

    #[test]
    fn ipsec_tunneln_skrivs_och_startas() {
        if crate::ipsec::charon_path().is_none() {
            return;
        }
        let (t, _, _) = ipsec_topo();
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        // Konfigurationen skrivs före starten, och starten körs i nodens
        // namnrymd med charon direkt från /usr/lib.
        assert!(pos("natlabb-ipsec") < pos("natlabb-ipsec-start"));
        // gw2 (högst id) svarar och startar därför före gw1.
        assert!(v[pos("natlabb-ipsec-start")].starts_with("ip netns exec vpn-gw2 sh -c"));
        assert!(pos("ip netns exec vpn-gw2 sh -c") < pos("ip netns exec vpn-gw1 sh -c"));
        assert!(v[pos("natlabb-ipsec-start")].contains(" /usr/lib/ipsec/charon"));
        // Båda sidorna skriver var sin konfiguration i sin egen katalog.
        let setups: Vec<_> = p
            .cmds()
            .filter(|c| c.argv.iter().any(|a| a == crate::ipsec::SETUP_NAME))
            .collect();
        assert_eq!(setups.len(), 2);
        assert_ne!(setups[0].argv[4], setups[1].argv[4]);
        assert_ne!(setups[0].argv[6], setups[1].argv[6]);
        assert_eq!(setups[0].res.as_ref().unwrap().kind, ResKind::File);
        assert_eq!(
            setups[0].undo.as_deref(),
            Some(&["rm", "-rf", "/run/natlabb/svc/vpn-gw2/s0"].map(String::from)[..])
        );
        // Starten kan ångras med `pkill -F` mot pid-filen.
        let start = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::ipsec::START_NAME))
            .unwrap();
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
        assert_eq!(
            start.undo.as_deref(),
            Some(&["pkill", "-F", "/run/natlabb/svc/vpn-gw2/s0/service.pid"].map(String::from)[..])
        );
        // Nedrivningen stoppar charon före namnrymden och tar bort filerna.
        let down = teardown_plan(&t);
        let d = lines(&down);
        let stop = d
            .iter()
            .position(|x| x.contains(crate::services::STOP_NAME))
            .unwrap();
        let del = d.iter().position(|x| x == "ip netns del vpn-gw1").unwrap();
        assert!(stop < del);
        assert!(d.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw1")));
    }

    #[test]
    fn ipsec_med_certifikat_skapar_ca_fore_gatewayerna() {
        if crate::ipsec::charon_path().is_none() {
            return;
        }
        let (mut t, gw1, gw2) = ipsec_topo();
        let psk = build_plan(&t, &PlanOptions::default());
        assert!(
            psk.cmds()
                .all(|c| !c.argv.iter().any(|a| a == crate::ipsec_cert::PKI_NAME))
        );
        for id in [gw1, gw2] {
            t.node_mut(id).unwrap().ns.services[0].ipsec_auth = crate::model::IpsecAuth::Certificate;
        }
        let v: Vec<String> = build_plan(&t, &PlanOptions::default())
            .cmds()
            .map(|c| cmd_line(&c.argv))
            .collect();
        let pos = |what: &str| v.iter().position(|x| x.contains(what)).unwrap();
        assert!(pos(crate::ipsec_cert::PKI_NAME) < pos(crate::ipsec::START_NAME));
        assert!(!v.join("\n").contains("PRIVATE KEY"));
        // Den som svarar (högst id) startar före den som kopplar upp sig.
        assert!(pos("ip netns exec vpn-gw2 sh -c") < pos("ip netns exec vpn-gw1 sh -c"));
        // En ändring på en sida utfärdar båda certifikaten på nytt.
        let mut new = t.clone();
        new.node_mut(gw2).unwrap().ns.services[0].ipsec_cert = crate::model::IpsecCert::Expired;
        let diff = diff_plan(&t, &new, &PlanOptions::default());
        let pki = diff
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::ipsec_cert::PKI_NAME))
            .expect("inga nya certifikat");
        assert_eq!(pki.argv.len(), 10);
        assert!(pki.argv.contains(&"expired".to_string()));
    }

    #[test]
    fn andrad_ipsec_skriver_om_bada_sidorna() {
        if crate::ipsec::charon_path().is_none() {
            return;
        }
        let (old, gw1, _) = ipsec_topo();
        let mut new = old.clone();
        new.node_mut(gw1).unwrap().ns.services[0].ipsec_proposal = "aes128-sha256-modp2048".into();
        let p = diff_plan(&old, &new, &PlanOptions::default());
        let v = lines(&p);
        assert!(v.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw1")));
        assert!(v.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw2")));
        assert_eq!(
            v.iter().filter(|x| x.contains(crate::ipsec::START_NAME)).count(),
            2
        );
    }

    #[test]
    fn andrad_openvpn_skriver_om_bada_sidorna() {
        let (old, gw1, _) = openvpn_topo();
        let mut new = old.clone();
        // En ny tunneladress på den ena sidan: den delade nyckeln skapas om,
        // så båda sidorna skrivs om.
        new.node_mut(gw1).unwrap().ns.services[0].vpn_address = "10.99.0.3/24".into();
        let p = diff_plan(&old, &new, &PlanOptions::default());
        let v = lines(&p);
        assert!(v.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw1")));
        assert!(v.iter().any(|x| x.contains("rm -rf /run/natlabb/svc/vpn-gw2")));
        assert_eq!(
            v.iter()
                .filter(|x| x.contains(crate::vpn::OPENVPN_START_NAME))
                .count(),
            2
        );
    }

    #[test]
    fn ids_skrivs_startas_och_far_en_ko_i_ips_laget() {
        use crate::model::{IdsMode, Service, ServiceEngine, ServiceKind};
        for engine in [ServiceEngine::Suricata, ServiceEngine::Snort] {
            let (mut t, pc) = tjanste_topo();
            t.node_mut(pc).unwrap().ns.forwarding = true;
            t.node_mut(pc).unwrap().ns.services = vec![Service {
                kind: ServiceKind::Ids,
                engine,
                ids_mode: IdsMode::Ips,
                ids_rules: crate::ids::default_rules(),
                ..Service::default()
            }];
            let p = build_plan(&t, &PlanOptions::default());
            let v = lines(&p);
            let pos = |needle: &str| {
                v.iter()
                    .position(|x| x.contains(needle))
                    .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
            };
            // Filerna skrivs före starten och kö-regeln läggs efter den, och
            // allt utom skrivningen körs i nodens namnrymd.
            assert!(pos("natlabb-ids ") < pos("natlabb-ids-start"));
            assert!(pos("natlabb-ids-start") < pos("natlabb-ids-queue"));
            assert!(v[pos("natlabb-ids-start")].starts_with("ip netns exec ts-web sh -c "));
            assert!(v[pos("natlabb-ids-start")].ends_with(&format!("{} ips 0", engine.program())));
            assert!(v[pos("natlabb-ids-queue")].starts_with("ip netns exec ts-web sh -c "));
            assert!(v[pos("natlabb-ids-queue")].ends_with(" up 0 forward"));
            // Starten har ett ångra-kommando, skriptet ett som tar bort
            // filerna och kö-regeln ett som tar bort tabellen.
            let start = p
                .cmds()
                .find(|c| c.argv.iter().any(|a| a == crate::ids::START_NAME))
                .unwrap();
            assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
            assert_eq!(
                start.undo.as_deref(),
                Some(&["pkill", "-F", "/run/natlabb/svc/ts-web/s0/service.pid"].map(String::from)[..])
            );
            let setup = p
                .cmds()
                .find(|c| c.argv.iter().any(|a| a == crate::ids::SETUP_NAME))
                .unwrap();
            assert_eq!(
                setup.undo.as_deref(),
                Some(&["rm", "-rf", "/run/natlabb/svc/ts-web/s0"].map(String::from)[..])
            );
            let queue = p
                .cmds()
                .find(|c| c.argv.iter().any(|a| a == crate::ids::QUEUE_NAME))
                .unwrap();
            assert_eq!(queue.res.as_ref().unwrap().kind, ResKind::Nft);
            let undo = queue.undo.as_ref().unwrap();
            assert_eq!(&undo[..4], ["ip", "netns", "exec", "ts-web"]);
            assert_eq!(&undo[undo.len() - 3..], ["down", "0", "forward"]);
            // Nedrivningen tar bort kö-regeln före stoppet.
            let down = lines(&teardown_plan(&t));
            let q = down.iter().position(|x| x.contains("natlabb-ids-queue")).unwrap();
            let stop = down
                .iter()
                .position(|x| x.contains(crate::services::STOP_NAME))
                .unwrap();
            assert!(q < stop, "{down:?}");
            assert!(down[q].ends_with(" down 0 forward"));
            // IDS-läget har ingen kö-regel.
            t.node_mut(pc).unwrap().ns.services[0].ids_mode = IdsMode::Ids;
            let v = lines(&build_plan(&t, &PlanOptions::default()));
            assert!(
                v.iter()
                    .any(|x| x.ends_with(&format!("{} ids eth0", engine.program())))
            );
            assert!(!v.iter().any(|x| x.contains("natlabb-ids-queue")), "{v:?}");
            assert!(
                !lines(&teardown_plan(&t))
                    .iter()
                    .any(|x| x.contains("natlabb-ids-queue"))
            );
        }
    }

    #[test]
    fn ids_andring_av_lage_tar_bort_ko_regeln_och_startar_om() {
        use crate::model::{IdsMode, Service, ServiceKind};
        let (mut old, pc) = tjanste_topo();
        old.node_mut(pc).unwrap().ns.forwarding = true;
        old.node_mut(pc).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Ids,
            engine: ServiceEngine::Suricata,
            ids_mode: IdsMode::Ips,
            ids_rules: crate::ids::default_rules(),
            ..Service::default()
        }];
        let mut new = old.clone();
        new.node_mut(pc).unwrap().ns.services[0].ids_mode = IdsMode::Ids;
        let v = lines(&diff_plan(&old, &new, &PlanOptions::default()));
        let q = v
            .iter()
            .position(|x| x.contains("natlabb-ids-queue") && x.ends_with(" down 0 forward"))
            .unwrap_or_else(|| panic!("saknar kö-borttagning: {v:?}"));
        let stop = v
            .iter()
            .position(|x| x.contains(crate::services::STOP_NAME))
            .unwrap();
        let start = v.iter().position(|x| x.contains("natlabb-ids-start")).unwrap();
        assert!(q < stop && stop < start, "{v:?}");
        // Och ingen kö-regel läggs om i IDS-läget.
        assert!(!v.iter().any(|x| x.ends_with(" up 0 forward")), "{v:?}");
    }

    #[test]
    fn tjanserna_rivs_fore_namnrymden() {
        let (t, _) = tjanste_topo();
        let down = teardown_plan(&t);
        let v = lines(&down);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x == needle)
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        let kill = down
            .cmds()
            .position(|c| c.argv.iter().any(|a| a == crate::services::STOP_NAME))
            .unwrap();
        assert!(kill < pos("ip netns del ts-web"));
        assert!(stops(&down, "/run/natlabb/svc/ts-web/s0/service.pid"));
        assert!(v.contains(&"rm -rf /run/natlabb/svc/ts-web".to_string()));
        assert!(v.contains(&"rm -rf /run/natlabb/svc".to_string()));
    }

    #[test]
    fn tjanste_diff_startar_bara_om_tjansten() {
        let (old, pc) = tjanste_topo();
        let mut new = old.clone();
        new.node_mut(pc).unwrap().ns.services[0].port = 8080;
        let p = diff_plan(&old, &new, &PlanOptions::default());
        let v = lines(&p);
        assert!(stops(&p, "/run/natlabb/svc/ts-web/s0/service.pid"));
        assert!(v.iter().any(|x| x.contains("ip netns exec ts-web nginx ")));
        // Noden byggs inte om.
        assert!(!v.contains(&"ip netns del ts-web".to_string()));
        // Inget händer när inget ändrats.
        assert_eq!(diff_plan(&old, &old, &PlanOptions::default()).cmds().count(), 0);
        // En ny nod utan tjänster startar inga processer.
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "u-sw");
        let pcn = named(&mut t, NodeKind::Pc, "u-pc");
        t.add_link(sw, pcn);
        assert!(
            !lines(&build_plan(&t, &PlanOptions::default()))
                .iter()
                .any(|x| x.contains("nginx"))
        );
    }

    #[test]
    fn lastbalanseraren_startas_och_rivs() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "lb-sw");
        let lb = named(&mut t, NodeKind::Pc, "lb-node");
        let l = t.add_link(sw, lb);
        t.link_mut(l).unwrap().b.iface.name = "eth0".into();
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.59.0.1/24".into()];
        t.node_mut(lb).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Balancer,
            engine: crate::model::ServiceEngine::Haproxy,
            backends: vec![crate::model::Backend {
                address: "10.59.0.2".into(),
                port: 0,
            }],
            ..crate::model::Service::default()
        }];
        let p = build_plan(&t, &PlanOptions::default());
        let start = p.cmds().find(|c| c.argv.iter().any(|a| a == "haproxy")).unwrap();
        // HAProxy får konfigurationen med `-f` och pid-filen med `-p`, i bakgrunden.
        let i = start.argv.iter().position(|a| a == "haproxy").unwrap();
        assert_eq!(
            &start.argv[i + 1..],
            [
                "-f",
                "/run/natlabb/svc/lb-node/s0/service.conf",
                "-p",
                "/run/natlabb/svc/lb-node/s0/service.pid",
                "-D"
            ]
        );
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
        // Ångra-kommandot stoppar processen med pid-filen.
        assert_eq!(
            start.undo.as_deref(),
            Some(&["pkill", "-F", "/run/natlabb/svc/lb-node/s0/service.pid"].map(String::from)[..])
        );
        // Konfigurationen skrivs före starten och tas bort av ångra-kommandot.
        let setup = p.cmds().find(|c| c.argv[0] == "sh").unwrap();
        assert_eq!(
            setup.undo.as_deref(),
            Some(&["rm", "-rf", "/run/natlabb/svc/lb-node/s0"].map(String::from)[..])
        );
        // Nedrivningen stoppar lastbalanseraren före namnrymden.
        let down = teardown_plan(&t);
        let v = lines(&down);
        let kill = down
            .cmds()
            .position(|c| c.argv.iter().any(|a| a == crate::services::STOP_NAME))
            .unwrap();
        assert!(kill < v.iter().position(|x| x == "ip netns del lb-node").unwrap());
        assert!(stops(&down, "/run/natlabb/svc/lb-node/s0/service.pid"));
        // En ändrad port startar bara om lastbalanseraren, inte noden.
        let mut new = t.clone();
        new.node_mut(lb).unwrap().ns.services[0].port = 8080;
        let d = diff_plan(&t, &new, &PlanOptions::default());
        assert!(stops(&d, "/run/natlabb/svc/lb-node/s0/service.pid"));
        assert!(
            lines(&d)
                .iter()
                .any(|x| x.contains("ip netns exec lb-node haproxy "))
        );
        assert!(!lines(&d).contains(&"ip netns del lb-node".to_string()));
    }

    fn dns_topo() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "dn-sw");
        let pc = named(&mut t, NodeKind::Pc, "dn-dns");
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().b.iface.name = "eth0".into();
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.58.0.1/24".into()];
        t.node_mut(pc).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Dns,
            engine: crate::model::ServiceEngine::Bind9,
            zones: vec![crate::model::Zone {
                name: "exempel.se".into(),
                records: vec![crate::model::DnsRecord {
                    kind: crate::model::DnsRecordKind::A,
                    name: "www".into(),
                    value: "10.58.0.2".into(),
                    priority: 0,
                }],
                ..crate::model::Zone::default()
            }],
            ..crate::model::Service::default()
        }];
        (t, pc)
    }

    #[test]
    fn dns_tjansten_startar_och_angras() {
        let (t, pc) = dns_topo();
        let p = build_plan(&t, &PlanOptions::default());
        let v = lines(&p);
        let pos = |needle: &str| {
            v.iter()
                .position(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("saknar {needle}: {v:?}"))
        };
        // Konfigurationen och zonfilerna skrivs före starten.
        assert!(pos("natlabb-dns") < pos("/named -c "));
        let setup = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == "natlabb-dns"))
            .unwrap();
        // Bind9 skriver under /var/cache/bind, som AppArmors profil tillåter.
        assert_eq!(setup.res.as_ref().unwrap().kind, ResKind::File);
        assert_eq!(
            setup.undo.as_deref(),
            Some(&["rm", "-rf", "/var/cache/bind/natlabb/dn-dns/s0"].map(String::from)[..])
        );
        let start = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a.ends_with("/named")))
            .unwrap();
        // Bind9 körs direkt, inte som en kopia i tjänstekatalogen.
        assert!(start.argv.contains(&"/usr/sbin/named".to_string()));
        assert_eq!(start.res.as_ref().unwrap().kind, ResKind::Process);
        assert_eq!(
            start.undo.as_deref(),
            Some(&["pkill", "-F", "/var/cache/bind/natlabb/dn-dns/s0/service.pid"].map(String::from)[..])
        );
        // Nedrivningen stoppar tjänsten innan namnrymden tas bort.
        let down_plan = teardown_plan(&t);
        let down = lines(&down_plan);
        let kill = down_plan
            .cmds()
            .position(|c| c.argv.iter().any(|a| a == crate::services::STOP_NAME))
            .unwrap();
        let del = down.iter().position(|x| x == "ip netns del dn-dns").unwrap();
        assert!(kill < del);
        assert!(stops(&down_plan, "/var/cache/bind/natlabb/dn-dns/s0/service.pid"));
        assert!(down.contains(&"rm -rf /run/natlabb/svc/dn-dns".to_string()));
        assert!(down.contains(&"rm -rf /var/cache/bind/natlabb/dn-dns".to_string()));
        assert!(down.contains(&"rmdir /var/cache/bind/natlabb".to_string()));
        // En ändrad zon startar bara om tjänsten, inte noden.
        let mut new = t.clone();
        new.node_mut(pc).unwrap().ns.services[0].zones[0].records[0].value = "10.58.0.3".into();
        let d = diff_plan(&t, &new, &PlanOptions::default());
        let v = lines(&d);
        assert!(stops(&d, "/var/cache/bind/natlabb/dn-dns/s0/service.pid"));
        assert!(
            v.iter()
                .any(|x| x.contains("/named -c ") && x.contains("/service.conf"))
        );
        assert!(!v.contains(&"ip netns del dn-dns".to_string()));
    }

    #[test]
    fn nodens_resolv_conf_skrivs_och_tas_bort() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "rv-sw");
        let pc = named(&mut t, NodeKind::Pc, "rv-pc");
        t.add_link(sw, pc);
        t.node_mut(pc).unwrap().ns.nameservers = vec!["10.0.0.53".into(), "inte-en-adress".into()];
        let p = build_plan(&t, &PlanOptions::default());
        let setup = p
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == crate::dns::RESOLV_NAME))
            .unwrap();
        assert_eq!(
            &setup.argv[..5],
            [
                "sh",
                "-c",
                crate::dns::resolv_script(),
                crate::dns::RESOLV_NAME,
                "rv-pc"
            ]
        );
        // Bara den välformade adressen skrivs.
        assert_eq!(&setup.argv[5..], ["10.0.0.53"]);
        assert_eq!(setup.res.as_ref().unwrap().kind, ResKind::File);
        assert_eq!(setup.res.as_ref().unwrap().name, "/etc/netns/rv-pc/resolv.conf");
        assert_eq!(
            setup.undo.as_deref(),
            Some(&["rm", "-f", "/etc/netns/rv-pc/resolv.conf"].map(String::from)[..])
        );
        // Nedrivningen tar bort filen innan namnrymden försvinner.
        let down = teardown_plan(&t);
        let dv = lines(&down);
        assert!(dv.contains(&"rm -f /etc/netns/rv-pc/resolv.conf".to_string()));
        assert!(dv.contains(&"rmdir /etc/netns/rv-pc".to_string()));
        let rm = dv
            .iter()
            .position(|x| x == "rm -f /etc/netns/rv-pc/resolv.conf")
            .unwrap();
        let del = dv.iter().position(|x| x == "ip netns del rv-pc").unwrap();
        assert!(rm < del);
        // En ändrad adress bygger om noden och skriver den nya filen.
        let mut t2 = t.clone();
        t2.node_mut(pc).unwrap().ns.nameservers = vec!["10.0.0.54".into()];
        let v = lines(&diff_plan(&t, &t2, &PlanOptions::default()));
        assert!(v.contains(&"rm -f /etc/netns/rv-pc/resolv.conf".to_string()));
        assert!(v.iter().any(|x| x.contains(crate::dns::RESOLV_NAME)));
        // Utan namnservrar blir det ingen fil.
        let mut t3 = t.clone();
        t3.node_mut(pc).unwrap().ns.nameservers.clear();
        let v = lines(&diff_plan(&t, &t3, &PlanOptions::default()));
        assert!(v.contains(&"rm -f /etc/netns/rv-pc/resolv.conf".to_string()));
        assert!(!v.iter().any(|x| x.contains(crate::dns::RESOLV_NAME)));
    }

    #[test]
    fn container_diff_ny_och_borttagen() {
        let old = ct_topo();
        let mut new = old.clone();
        // Ta bort den nya Docker-containern ct1 och den befintliga ct3.
        let c1 = new.nodes.iter().find(|n| n.name == "ct1").unwrap().id;
        let c3 = new.nodes.iter().find(|n| n.name == "ct3").unwrap().id;
        new.links
            .retain(|l| ![l.a.node, l.b.node].contains(&c1) && ![l.a.node, l.b.node].contains(&c3));
        new.nodes.retain(|n| n.id != c1 && n.id != c3);
        let v = lines(&diff_plan(&old, &new, &PlanOptions::default()));
        assert!(v.iter().any(|x| x.ends_with("natlabb-ct-rm docker ct1")));
        assert!(
            !v.iter()
                .any(|x| x.contains("natlabb-ct-rm") && x.contains("webb"))
        );
        assert!(v.contains(&"ip netns del ct3".to_string()));
        // ct2 är orörd.
        assert!(!v.iter().any(|x| x.contains("ct2")));
    }

    /// Open vSwitch med 802.1X på porten mot `dt-a`.
    fn ovs_dot1x_topo() -> Topology {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "dt-sw");
        let a = named(&mut t, NodeKind::Pc, "dt-a");
        let l = t.add_link(sw, a);
        t.link_mut(l).unwrap().a.iface.dot1x = true;
        t.node_mut(sw).unwrap().switch.dot1x = Some(crate::model::Dot1x {
            address: "10.0.0.250/24".into(),
            server: "10.0.0.1".into(),
            ..crate::model::Dot1x::default()
        });
        t
    }

    #[test]
    fn open_vswitch_spärrar_porten_innan_den_slås_på() {
        let t = ovs_dot1x_topo();
        let port = dot1x::ports(&t, &t.nodes[0]).remove(0);
        let drop = dot1x::drop_flow(&port);
        for userspace in [false, true] {
            let o = PlanOptions {
                ovs_userspace: userspace,
                ..PlanOptions::default()
            };
            let p = build_plan(&t, &o);
            let argv: Vec<&Vec<String>> = p.cmds().map(|c| &c.argv).collect();
            let at = |f: &dyn Fn(&Vec<String>) -> bool| argv.iter().position(|a| f(a)).unwrap();
            let guard = at(&|a| a[0] == "nft" && a[1].starts_with("add table netdev "));
            let add = at(&|a| a.contains(&"add-port".to_string()) && a.contains(&port));
            let flow = at(&|a| a.last() == Some(&drop));
            let up = at(&|a| a.join(" ") == format!("ip link set {port} up"));
            assert!(
                guard < add && add < flow && flow < up,
                "{guard} {add} {flow} {up}"
            );
            let v: Vec<String> = argv.iter().map(|a| a.join(" ")).collect();
            assert_eq!(
                v.iter()
                    .filter(|x| x.ends_with(&format!("link set {port} up")))
                    .count(),
                1
            );
            assert_eq!(
                v.iter().any(|x| x.contains("fail_mode=secure")),
                userspace,
                "{v:?}"
            );
            assert_eq!(v.iter().any(|x| x.ends_with(&dot1x::normal_flow())), userspace);
            assert!(!v.iter().any(|x| x.starts_with("bridge ")), "{v:?}");
        }
    }

    /// Som [`ovs_dot1x_topo`], men med två kablar i ett LACP-bond.
    fn ovs_dot1x_bond_topo() -> Topology {
        let mut t = ovs_dot1x_topo();
        let (sw, a) = (t.nodes[0].id, t.nodes[1].id);
        t.add_link(sw, a);
        bond::set(&mut t, sw, a, Some(BondMode::Lacp)).unwrap();
        t
    }

    #[test]
    fn open_vswitch_bond_spärras_på_varje_kabel() {
        let t = ovs_dot1x_bond_topo();
        let devs = dot1x::port_devices(&t, &t.nodes[0]).remove(0).devs;
        assert_eq!(devs.len(), 2);
        for userspace in [false, true] {
            let o = PlanOptions {
                ovs_userspace: userspace,
                ..PlanOptions::default()
            };
            let v = lines(&build_plan(&t, &o));
            let at = |f: &dyn Fn(&str) -> bool| v.iter().position(|x| f(x)).unwrap();
            let guard = at(&|x| x.contains("add table netdev "));
            for dev in &devs {
                let flow = at(&|x| x.contains(&dot1x::drop_flow(dev)));
                let up = format!("ip link set {dev} up");
                assert!(guard < flow && flow < at(&|x| x == up), "{v:?}");
                assert_eq!(v.iter().filter(|x| **x == up).count(), 1, "{v:?}");
            }
        }
        // En ändring av inloggningen tar inte bort spärrflödena på bondets kablar.
        let mut t2 = t.clone();
        t2.nodes[0].switch.dot1x.as_mut().unwrap().secret = "annan".into();
        let p = diff_plan(&t, &t2, &PlanOptions::default());
        for dev in &devs {
            let filter = dot1x::drop_flow_filter(dev);
            assert!(p.cmds().all(|c| c.argv.last() != Some(&filter)));
        }
        // En tredje kabel bygger om bondet, och även den spärras.
        let mut t3 = t.clone();
        t3.add_link(t3.nodes[0].id, t3.nodes[1].id);
        let (sw, a) = (t3.nodes[0].id, t3.nodes[1].id);
        bond::set(&mut t3, sw, a, Some(BondMode::Lacp)).unwrap();
        let v = lines(&diff_plan(&t, &t3, &PlanOptions::default()));
        for dev in dot1x::port_devices(&t3, &t3.nodes[0]).remove(0).devs {
            assert!(v.iter().any(|x| x.contains(&dot1x::drop_flow(&dev))), "{dev}");
        }
        // Nedrivningen tar bort flödena på båda kablarna.
        let v = lines(&teardown_plan(&t));
        for dev in &devs {
            assert!(v.iter().any(|x| x.ends_with(&dot1x::drop_flow_filter(dev))));
        }
    }

    #[test]
    fn open_vswitch_ändring_öppnar_aldrig_porten() {
        let t = ovs_dot1x_topo();
        let mut t2 = t.clone();
        t2.node_mut(t2.nodes[0].id)
            .unwrap()
            .switch
            .dot1x
            .as_mut()
            .unwrap()
            .secret = "annan".into();
        let port = dot1x::ports(&t, &t.nodes[0]).remove(0);
        let filter = dot1x::drop_flow_filter(&port);
        let table = format!("delete table netdev {}", dot1x::table_name(t.nodes[0].id));
        for userspace in [false, true] {
            let o = PlanOptions {
                ovs_userspace: userspace,
                ..PlanOptions::default()
            };
            let p = diff_plan(&t, &t2, &o);
            assert!(p.cmds().all(|c| c.argv.last() != Some(&table)));
            assert!(p.cmds().all(|c| c.argv.last() != Some(&filter)));
            assert!(!p.cmds().any(|c| c.argv.contains(&"del-br".to_string())));
        }
        // Stängs 802.1X av tas flödet och tabellen bort, och en brygga i
        // användarläge byggs om så att den inte ligger kvar i `secure`.
        let mut off = t.clone();
        off.links[0].a.iface.dot1x = false;
        for userspace in [false, true] {
            let o = PlanOptions {
                ovs_userspace: userspace,
                ..PlanOptions::default()
            };
            let p = diff_plan(&t, &off, &o);
            assert!(p.cmds().any(|c| c.argv.last() == Some(&filter)));
            assert!(p.cmds().any(|c| c.argv.last() == Some(&table)));
            let rebuilt = p.cmds().any(|c| c.argv.contains(&"del-br".to_string()));
            assert_eq!(rebuilt, userspace);
        }
    }

    #[test]
    fn https_skapar_ca_och_tillit_och_bygger_om_vid_andring() {
        let mut t = Topology::default();
        let web = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(web).unwrap().name = "web1".into();
        t.node_mut(pc).unwrap().name = "pc1".into();
        let l = t.add_link(web, pc);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        t.node_mut(web).unwrap().ns.services = vec![crate::model::Service::default()];
        let opts = PlanOptions::default();
        let text = |p: &Plan| p.cmds().map(|c| c.argv.join(" ")).collect::<Vec<_>>().join("\n");
        let plain = text(&build_plan(&t, &opts));
        assert!(!plain.contains("natlabb-lab-pki") && !plain.contains("/etc/netns/pc1/ssl"));
        let mut tls = t.clone();
        tls.node_mut(web).unwrap().ns.services[0].https = true;
        let built = text(&build_plan(&tls, &opts));
        let pos = |s: &str| built.find(s).unwrap_or_else(|| panic!("{s} saknas"));
        assert!(pos(crate::webcert::PKI_NAME) < pos("natlabb-trust"));
        assert!(pos("natlabb-trust") < pos("nginx -c"));
        let down = text(&teardown_plan(&tls));
        assert!(down.contains("rm -rf /etc/netns/pc1/ssl") && down.contains("rm -rf /run/natlabb/ca"));
        // Ett annat certifikat: allt utfärdas om. Ingen ändring: inget.
        assert!(!text(&diff_plan(&tls, &tls, &opts)).contains(crate::webcert::PKI_NAME));
        let mut bad = tls.clone();
        bad.node_mut(web).unwrap().ns.services[0].web_cert = crate::model::WebCert::Expired;
        let d = text(&diff_plan(&tls, &bad, &opts));
        assert!(d.contains(crate::webcert::PKI_NAME) && d.contains("natlabb-trust"));
        // HTTPS av: tilliten tas bort.
        let d = text(&diff_plan(&tls, &t, &opts));
        assert!(d.contains("rm -rf /etc/netns/pc1/ssl") && !d.contains(crate::webcert::PKI_NAME));
    }
}
