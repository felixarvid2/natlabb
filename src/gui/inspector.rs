//! Egenskapspanelen för den markerade enheten eller kabeln.

use crate::i18n::{tr, trf, trl};
use std::collections::{HashMap, HashSet};

use eframe::egui::{self, Color32, RichText};

use super::canvas::Selection;
use crate::addressing;
use crate::azure::{self, Account, AzVm};
use crate::balance;
use crate::mstp::{Instance, Mstp};

#[path = "inspector_acl.rs"]
mod acl_ui;
#[path = "inspector_ad.rs"]
pub(super) mod ad_section;
#[path = "inspector_live.rs"]
mod live;
use crate::bond::{self, BondMode};
#[path = "inspector_eigrp.rs"]
mod eigrp_section;
#[path = "inspector_evpn.rs"]
mod evpn_ui;
#[path = "inspector_flode.rs"]
mod flode_ui;
#[path = "inspector_hsrp.rs"]
mod hsrp_section;
#[path = "inspector_iot.rs"]
mod iot_section;
#[path = "inspector_isis.rs"]
mod isis_ui;
#[path = "inspector_matvarden.rs"]
mod mat_ui;
#[path = "inspector_mcast.rs"]
mod mcast_ui;
#[path = "inspector_modbus.rs"]
mod modbus_section;
#[path = "inspector_mpls.rs"]
mod mpls_ui;
#[path = "inspector_nat64.rs"]
mod nat64_ui;
#[path = "inspector_pd.rs"]
mod pd_ui;
#[path = "inspector_pppoe.rs"]
mod pppoe;
#[path = "inspector_qos.rs"]
mod qos_ui;
#[path = "inspector_routing.rs"]
mod routing;
#[path = "inspector_sr.rs"]
mod sr_ui;
#[path = "inspector_srv6.rs"]
mod srv6_ui;
#[path = "inspector_ssh.rs"]
mod ssh_ui;
#[path = "inspector_tunnel.rs"]
mod tunnel;
#[path = "inspector_voip.rs"]
mod voip_section;
#[path = "inspector_vrrp.rs"]
mod vrrp;
#[path = "inspector_wan.rs"]
mod wan_ui;
#[path = "inspector_wifi.rs"]
mod wifi;
use crate::model::{
    Appliance, Auto6, Dot1x, EapLogin, Endpoint, ForwardPort, ForwardProto, Iface, Link, LinkId, MAX_IFNAME,
    Node, NodeId, NodeKind, Placement, Route, SubIface, SwitchConfig, Topology, VlanMode, Vxlan,
};
use crate::netem;
use crate::plan;
use crate::status::StatusMap;
use crate::validate::{Problem, Severity};
use crate::vm;
pub use live::ReadOut;

/// Det panelen behöver veta om läget utanför topologin.
pub struct InspectorInfo<'a> {
    /// Har nätet byggts?
    pub applied: bool,
    pub status: &'a StatusMap,
    /// Spanning tree-läget per switch (avläst i ett byggt nät).
    pub stp: &'a std::collections::BTreeMap<String, crate::stp::Bridge>,
    pub problems: &'a [Problem],
    pub vm: VmUi<'a>,
    pub az: AzureUi<'a>,
    pub aws: AwsUi<'a>,
    /// Avläsningar som appen gjort (nyckel från `InspectorAction::Read`).
    pub reads: &'a HashMap<String, ReadOut>,
    /// Labbets nyckel, som namnger sparade data utan `data_id`.
    pub data_lab: &'a str,
    /// Kubernetes-klustrens status i det byggda nätet.
    pub k8s: &'a HashMap<String, Result<crate::k8s::Status, String>>,
    /// Gäst i någon annans ritning: det bara värden får ändra är skrivskyddat.
    pub guest: bool,
    /// Portarna på 127.0.0.1 där SSH-servern lyssnar.
    pub ssh_ports: &'a std::collections::BTreeMap<NodeId, u16>,
    pub rest_ports: &'a std::collections::BTreeMap<NodeId, u16>,
    pub gnmi_ports: &'a std::collections::BTreeMap<NodeId, u16>,
}

/// Läget för VM:ar och nedladdningar.
pub struct VmUi<'a> {
    /// Avbildens id -> (hämtat, totalt) byte för pågående nedladdningar.
    pub downloads: &'a HashMap<String, (u64, u64)>,
    /// VM-enheter som körs.
    pub running: &'a HashSet<NodeId>,
    /// VM-enheter som förbereds eller väntar på bygget.
    pub starting: &'a HashSet<NodeId>,
    /// Senaste avläsningen av system-VM:ar.
    pub live: &'a HashMap<NodeId, crate::vmsys::agent::Info>,
    /// QEMU (eller verktyg som behövs för VM:ar) saknas.
    pub missing_qemu: bool,
}

/// Hur tunneln till en Azure-nod mår.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tunnel {
    /// Ännu inte kontrollerad.
    Unknown,
    /// Senaste kontakt för så här många sekunder sedan.
    Up(u64),
    /// Ingen kontakt, och så här länge har vi väntat.
    NoContact(u64),
}

/// Läget för Azure.
pub struct AzureUi<'a> {
    /// Finns az på datorn?
    pub installed: bool,
    /// `None` = vet inte än (kontrollerar).
    pub logged_in: Option<bool>,
    pub account: Option<&'a Account>,
    pub vms: &'a [AzVm],
    pub vms_loading: bool,
    /// Pågående åtgärd per nod ("Ansluter…", "Startar VM:en i Azure…").
    pub busy: &'a HashMap<NodeId, String>,
    /// Lägesrader från Anslut per nod.
    pub progress: &'a HashMap<NodeId, Vec<String>>,
    pub tunnel: &'a HashMap<NodeId, Tunnel>,
    /// WireGuard saknas på datorn.
    pub missing_wg: bool,
    /// Läget är Bygg med knappen.
    pub manual: bool,
}

/// Läget för AWS. Jobb, lägesrader och tunnlar finns i `AzureUi` (gemensamma).
pub struct AwsUi<'a> {
    pub installed: bool,
    /// `None` = vet inte än (kontrollerar).
    pub logged_in: Option<bool>,
    pub identity: Option<&'a crate::aws::Identity>,
    pub profile: &'a str,
    pub region: &'a str,
    pub instances: &'a [crate::aws::Instance],
    pub loading: bool,
}

/// Saker panelen ber appen göra.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InspectorAction {
    OpenOverview,
    /// Öppna fönstret Zero trust.
    OpenZeroTrust,
    /// Prova att `user` loggar in i domänen från datorn `client`.
    AdLogin {
        client: String,
        user: String,
        password: String,
    },
    /// Öppna kommandologgen (vem körde vad över SSH).
    OpenAudit,
    /// Öppna fönstret Webbrandvägg.
    OpenWaf,
    /// Markera länken på ritytan.
    SelectLink(LinkId),
    /// Kommandoraden (IOS-lik) på en router eller switch.
    Kommandorad(NodeId),
    /// Fönstret Telefoni med telefonen som uppringare.
    Telefoni(NodeId),
    /// Fönstret IoT.
    OpenIot,
    OpenModbus,
    StartVm(NodeId),
    RemoveLink(LinkId),
    RemoveNode(NodeId),
    /// Lägg texten på urklipp. `what` används i bekräftelsen.
    Copy {
        text: String,
        what: &'static str,
    },
    /// Visa ett kort meddelande.
    Notice(String),
    DownloadImage(String),
    StopVm(NodeId),
    ContainerStart(NodeId),
    ContainerStop(NodeId),
    ContainerLogs(NodeId),
    ContainerConsole(NodeId),
    ContainerWindow,
    /// Fråga om filerna eller breven för tjänsten `index` på noden ska tas bort.
    DataClear {
        node: NodeId,
        index: usize,
    },
    /// Starta om tjänsten `index` på noden.
    ServiceRestart {
        node: NodeId,
        index: usize,
    },
    /// Töm de inlärda adresserna på switchporten och slå på den igen.
    PortSecurityReset {
        node: NodeId,
        ifname: String,
    },
    ResetDisk(NodeId),
    /// Skriv grundinställningen till en system-VM igen.
    VmWrite(NodeId),
    /// Läs av en system-VM och pinga dess adresser.
    VmStatus(NodeId),
    InstallQemu,
    AzureOpenWindow,
    AzureRefreshVms,
    AzureConnect(NodeId),
    AzureDisconnect(NodeId),
    AzureStartVm(NodeId),
    AzureStopVm(NodeId),
    AzureInstallWg,
    AwsOpenWindow,
    AwsRefresh,
    AwsConnect(NodeId),
    AwsDisconnect(NodeId),
    AwsStart(NodeId),
    AwsStop(NodeId),
    OpenUrl(String),
    /// Kör ett kommando som root en gång i bakgrunden och säg hur det gick.
    Run {
        what: String,
        argv: Vec<String>,
    },
    /// Läs av något som root (körs om i bakgrunden så länge sektionen visas).
    Read {
        key: String,
        argv: Vec<String>,
        every_ms: u64,
    },
    /// Öppna kabeln eller gränssnittet i Wireshark.
    /// Öppnar fönstret Kubernetes.
    OpenKubernetes,
    OpenMetrics,
    OpenGrafana,
    /// Kopiera Grafanas adminlösenord (nodens namn).
    GrafanaPassword(String),
    /// Öppnar fönstret SD-WAN.
    OpenSdwan,
    /// Öppnar fönstret SIEM.
    OpenSiem,
    /// Öppnar fönstret med gästportalens inloggade.
    OpenPortal,
    OpenWireshark {
        link: LinkId,
        node: Option<NodeId>,
    },
    /// Wireshark på veth-änden under MACsec: det krypterade på kabeln.
    CaptureCable {
        link: LinkId,
        node: NodeId,
    },
    /// Fånga till en PCAP-fil.
    CapturePcap {
        link: LinkId,
        node: Option<NodeId>,
    },
}

#[path = "inspector_kryptdns.rs"]
mod dns_section;
#[path = "inspector_k8s.rs"]
mod k8s_section;
#[path = "inspector_macsec.rs"]
mod macsec_section;
#[path = "inspector_portal.rs"]
mod portal_section;
#[path = "inspector_sdwan.rs"]
mod sdwan_section;
#[path = "inspector_siem.rs"]
mod siem_section;
#[path = "inspector_waf.rs"]
mod waf_section;

pub fn show(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    selection: Selection,
    info: &InspectorInfo<'_>,
) -> Vec<InspectorAction> {
    let mut actions = Vec::new();
    // Breda tabeller ska kunna rullas utan att trycka undan ritytan.
    egui::ScrollArea::both()
        .id_salt(("inspector_scroll", selection))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Radbruten text avrundas uppåt; utan marginalen ger en pixel en rullist.
            ui.set_max_width(ui.available_width() - 4.0);
            match selection {
                Selection::Node(id) if topo.node(id).is_some() => {
                    node_view(ui, topo, id, info, &mut actions);
                }
                Selection::Link(id) if topo.link(id).is_some() => {
                    link_view(ui, topo, id, info, &mut actions);
                }
                _ => nothing_view(ui, topo, info, &mut actions),
            }
        });
    actions
}

// ---------------------------------------------------------------------------
// Hjälpfunktioner

/// En textruta med eget textminne, så att halvskrivna värden (t.ex. `10.0.0.1/24,`)
/// inte skrivs över medan man skriver. Returnerar ett nytt värde när texten
/// tolkas till något annat än `cur`.
fn buf_edit<T: PartialEq>(
    ui: &mut egui::Ui,
    id: egui::Id,
    cur: &T,
    to_text: impl Fn(&T) -> String,
    parse: impl Fn(&str) -> Option<T>,
    hint: &str,
    width: f32,
) -> Option<T> {
    let model_text = to_text(cur);
    let (mut text, last): (String, String) = ui
        .data_mut(|d| d.get_temp(id))
        .unwrap_or((model_text.clone(), model_text.clone()));
    if last != model_text {
        // Värdet ändrades utifrån (ångra, annan ruta): börja om från modellen.
        text = model_text.clone();
    }
    let resp = ui.add(
        egui::TextEdit::singleline(&mut text)
            .id(id.with("te"))
            .hint_text(trl(hint).into_owned())
            .desired_width(width),
    );
    let mut last = model_text;
    let mut new = None;
    if resp.changed()
        && let Some(v) = parse(&text)
        && &v != cur
    {
        last = to_text(&v);
        new = Some(v);
    }
    ui.data_mut(|d| d.insert_temp(id, (text, last)));
    new
}

fn parse_addrs(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}

fn parse_mtu(s: &str) -> Option<Option<u32>> {
    let s = s.trim();
    if s.is_empty() {
        return Some(None);
    }
    s.parse::<u32>()
        .ok()
        .filter(|v| (68..=65535).contains(v))
        .map(Some)
}

fn parse_vid(s: &str) -> Option<Option<u16>> {
    let s = s.trim();
    if s.is_empty() {
        return Some(None);
    }
    s.parse::<u16>().ok().filter(|v| (1..=4094).contains(v)).map(Some)
}

fn parse_u16_list(s: &str) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    for w in s
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|x| !x.is_empty())
    {
        out.push(w.parse::<u16>().ok().filter(|v| (1..=4094).contains(v))?);
    }
    Some(out)
}

const NFT_EXAMPLE: &str = "table inet filter {\n  chain forward {\n    type filter hook forward priority 0; policy accept;\n  }\n}\n";

/// Redigerar en lista VXLAN-tunnlar. `host`: tunnlarna ligger i en värd
/// (underlay-gränssnitt som listruta, kan kopplas till bryggan). Annars i en
/// switch (alltid en port; `vlan` visar VLAN-läget för Open vSwitch).
fn vxlan_list(
    ui: &mut egui::Ui,
    key: (&'static str, NodeId),
    list: &mut Vec<Vxlan>,
    ifnames: &[String],
    host: bool,
    vlan: bool,
) {
    let mut del = None;
    let count = list.len();
    for (i, vx) in list.iter_mut().enumerate() {
        ui.group(|ui| {
            egui::Grid::new(("vx_grid", key, i))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Namn"));
                    ui.add(egui::TextEdit::singleline(&mut vx.name).desired_width(150.0));
                    ui.end_row();
                    ui.label(tr("VNI"));
                    ui.add(egui::DragValue::new(&mut vx.vni).range(0..=16_777_215));
                    ui.end_row();
                    ui.label(tr("UDP-port"));
                    ui.add(egui::DragValue::new(&mut vx.dstport).range(1..=65535));
                    ui.end_row();
                    ui.label(tr("Lokal adress"));
                    ui.add(
                        egui::TextEdit::singleline(&mut vx.local)
                            .desired_width(150.0)
                            .hint_text("10.0.0.1"),
                    );
                    ui.end_row();
                    ui.label(tr("Andra sidans adress"));
                    ui.add(
                        egui::TextEdit::singleline(&mut vx.remote)
                            .desired_width(150.0)
                            .hint_text("10.0.0.2"),
                    );
                    ui.end_row();
                    ui.label(tr("Underlay-gränssnitt"));
                    if host {
                        dev_combo(ui, ("vx_dev", key, i), &mut vx.dev, ifnames, 150.0);
                    } else {
                        ui.add(
                            egui::TextEdit::singleline(&mut vx.dev)
                                .desired_width(150.0)
                                .hint_text(tr("(valfritt)")),
                        );
                    }
                    ui.end_row();
                    if vlan {
                        ui.label(tr("VLAN"));
                        vlan_mode_editor(ui, ("vx_vlan", key, i), &mut vx.vlan);
                        ui.end_row();
                    }
                });
            if host {
                ui.checkbox(&mut vx.bridged, tr("Koppla till bryggan"));
            }
            if ui.button(tr("Ta bort tunneln")).clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        list.remove(i);
    }
    if ui.button(tr("+ Lägg till VXLAN")).clicked() {
        list.push(Vxlan {
            name: format!("vxlan{count}"),
            dev: if host {
                ifnames.first().cloned().unwrap_or_default()
            } else {
                String::new()
            },
            ..Vxlan::default()
        });
    }
}

/// Radioknappar för VLAN-läget på en port eller tunnel i Open vSwitch.
fn vlan_mode_editor(ui: &mut egui::Ui, key: impl std::hash::Hash + std::fmt::Debug, vlan: &mut VlanMode) {
    ui.vertical(|ui| {
        let is_none = matches!(vlan, VlanMode::None);
        if ui.radio(is_none, tr("Ingen (trunk för alla)")).clicked() && !is_none {
            *vlan = VlanMode::None;
        }
        ui.horizontal(|ui| {
            let is_access = matches!(vlan, VlanMode::Access(_));
            if ui.radio(is_access, tr("Access")).clicked() && !is_access {
                *vlan = VlanMode::Access(1);
            }
            if let VlanMode::Access(mut v) = *vlan
                && ui.add(egui::DragValue::new(&mut v).range(1..=4094)).changed()
            {
                *vlan = VlanMode::Access(v);
            }
        });
        let is_trunk = matches!(vlan, VlanMode::Trunk(_));
        if ui.radio(is_trunk, tr("Trunk")).clicked() && !is_trunk {
            *vlan = VlanMode::Trunk(Vec::new());
        }
        if let VlanMode::Trunk(list) = vlan.clone() {
            let id = egui::Id::unique(("trunk", key));
            if let Some(v) = buf_edit(
                ui,
                id,
                &list,
                |l| l.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "),
                parse_u16_list,
                "110, 120",
                150.0,
            ) {
                *vlan = VlanMode::Trunk(v);
            }
        }
    });
}

/// VLAN på en port i en Linuxbrygga: otaggad, access (PVID) eller trunk med
/// tillåtna VLAN och ett valfritt otaggat (native) VLAN.
fn bridge_vlan_editor(
    ui: &mut egui::Ui,
    key: impl std::hash::Hash + std::fmt::Debug,
    vlan: &mut VlanMode,
    native: &mut Option<u16>,
) {
    ui.vertical(|ui| {
        let is_none = matches!(vlan, VlanMode::None);
        if ui.radio(is_none, tr("Ingen (otaggad)")).clicked() && !is_none {
            *vlan = VlanMode::None;
            *native = None;
        }
        ui.horizontal(|ui| {
            let is_access = matches!(vlan, VlanMode::Access(_));
            if ui.radio(is_access, tr("Access")).clicked() && !is_access {
                *vlan = VlanMode::Access(1);
                *native = None;
            }
            if let VlanMode::Access(mut v) = *vlan
                && ui.add(egui::DragValue::new(&mut v).range(1..=4094)).changed()
            {
                *vlan = VlanMode::Access(v);
            }
        });
        let is_trunk = matches!(vlan, VlanMode::Trunk(_));
        if ui.radio(is_trunk, tr("Trunk")).clicked() && !is_trunk {
            *vlan = VlanMode::Trunk(Vec::new());
        }
        if let VlanMode::Trunk(list) = vlan.clone() {
            let id = egui::Id::unique(("bridge_trunk", &key));
            if let Some(v) = buf_edit(
                ui,
                id,
                &list,
                |l| l.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "),
                parse_u16_list,
                "110, 120",
                150.0,
            ) {
                *vlan = VlanMode::Trunk(v);
            }
            ui.horizontal(|ui| {
                ui.label(tr("Otaggat (native)"));
                let id = egui::Id::unique(("bridge_native", &key));
                if let Some(v) = buf_edit(
                    ui,
                    id,
                    native,
                    |v| v.map(|x| x.to_string()).unwrap_or_default(),
                    parse_vid,
                    "inget",
                    90.0,
                ) {
                    *native = v;
                }
            });
        }
    });
}

/// Redigerar VLAN-subgränssnitten på ett gränssnitt (`parent.vid`).
fn subif_list(
    ui: &mut egui::Ui,
    key: (LinkId, NodeId),
    parent: &str,
    subs: &mut Vec<SubIface>,
    vrfs: &[String],
) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("VLAN-subgränssnitt")).strong());
    let mut del = None;
    for (i, sub) in subs.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(sub.name(parent)).monospace());
                ui.label(tr("VLAN"));
                ui.add(egui::DragValue::new(&mut sub.vid).range(1..=4094));
                if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                    del = Some(i);
                }
            });
            egui::Grid::new(("sub_grid", key, i))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Adresser"));
                    let id = egui::Id::unique(("sub_addrs", key, i));
                    if let Some(v) = buf_edit(
                        ui,
                        id,
                        &sub.addrs,
                        |a| a.join(", "),
                        |s| Some(parse_addrs(s)),
                        "10.10.110.1/24",
                        170.0,
                    ) {
                        sub.addrs = v;
                    }
                    ui.end_row();
                    ui.label(tr("MTU"));
                    let id = egui::Id::unique(("sub_mtu", key, i));
                    if let Some(v) = buf_edit(
                        ui,
                        id,
                        &sub.mtu,
                        |m| m.map(|x| x.to_string()).unwrap_or_default(),
                        parse_mtu,
                        "standard",
                        170.0,
                    ) {
                        sub.mtu = v;
                    }
                    ui.end_row();
                    if !vrfs.is_empty() || !sub.vrf.is_empty() {
                        ui.label(tr("VRF"));
                        vrf_combo(ui, ("sub_vrf", key, i), &mut sub.vrf, vrfs, 145.0);
                        ui.end_row();
                    }
                });
        });
    }
    if let Some(i) = del {
        subs.remove(i);
    }
    if ui.button(tr("+ Lägg till VLAN")).clicked() {
        let vid = (1..=4094u16)
            .step_by(1)
            .find(|v| !subs.iter().any(|s| s.vid == *v))
            .unwrap_or(1);
        let vid = if subs.is_empty() { 10 } else { vid };
        subs.push(SubIface {
            vid,
            ..SubIface::default()
        });
    }
}

fn title(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(trl(text)).strong().size(17.0));
    ui.add_space(2.0);
    ui.separator();
    ui.add_space(3.0);
}

fn heading(ui: &mut egui::Ui, text: &str) {
    ui.add_space(7.0);
    ui.separator();
    ui.label(RichText::new(trl(text)).strong().size(14.5));
}

fn red(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(240, 100, 100)
    } else {
        Color32::from_rgb(190, 30, 30)
    }
}

pub(super) fn yellow(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(235, 200, 90)
    } else {
        Color32::from_rgb(160, 110, 0)
    }
}

/// Gränssnittsnamnen i noden (för listrutor).
fn node_ifnames(topo: &Topology, id: NodeId) -> Vec<String> {
    let topo = bond::logical(topo);
    let mut v = Vec::new();
    for l in topo.links_of(id) {
        if let Some((own, peer)) = l.ends_for(id)
            && let Some(p) = topo.placement(own, peer)
            && !v.contains(&p.ifname)
        {
            v.push(p.ifname);
        }
    }
    v
}

fn ends_mut(l: &mut Link, node: NodeId) -> (&mut Endpoint, &mut Endpoint) {
    let Link { a, b, .. } = l;
    if a.node == node { (a, b) } else { (b, a) }
}

/// Valet av VRF för ett gränssnitt eller en rutt.
fn vrf_combo(
    ui: &mut egui::Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    names: &[String],
    width: f32,
) {
    let shown = if value.is_empty() {
        tr("(ingen)").to_string()
    } else if names.contains(value) {
        value.clone()
    } else {
        trf(format!("{value} (saknas)"))
    };
    egui::ComboBox::from_id_salt(salt)
        .width(width)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            ui.selectable_value(value, String::new(), tr("(ingen)"));
            for c in names {
                ui.selectable_value(value, c.clone(), c);
            }
        });
}

/// VRF-namnen i noden.
fn vrf_names(topo: &Topology, id: NodeId) -> Vec<String> {
    topo.node(id)
        .map(|n| n.ns.vrfs.iter().map(|v| v.name.clone()).collect())
        .unwrap_or_default()
}

fn dev_combo(
    ui: &mut egui::Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    choices: &[String],
    width: f32,
) {
    let shown = if value.is_empty() {
        tr("(ingen)").to_string()
    } else {
        value.clone()
    };
    egui::ComboBox::from_id_salt(salt)
        .width(width)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            ui.selectable_value(value, String::new(), tr("(ingen)"));
            for c in choices {
                ui.selectable_value(value, c.clone(), c);
            }
        });
}

// ---------------------------------------------------------------------------
// Inget markerat

fn nothing_view(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr("Nätet")).strong().size(17.0));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .link(tr("Visa översikt"))
                .on_hover_text(tr("Öppna nätverksöversikten"))
                .clicked()
            {
                actions.push(InspectorAction::OpenOverview);
            }
        });
    });
    ui.add_space(4.0);
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .inner_margin(10)
        .corner_radius(8)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let width = (ui.available_width() - 3.0 * ui.spacing().item_spacing.x) * 0.5;
                for (i, (label, count)) in [
                    (tr("Enheter"), topo.nodes.len()),
                    (tr("Kablar"), topo.links.len()),
                ]
                .into_iter()
                .enumerate()
                {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.allocate_ui_with_layout(
                        egui::vec2(width, 24.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(width);
                            ui.label(RichText::new(count.to_string()).strong().size(19.0));
                            ui.weak(label);
                        },
                    );
                }
            });
        });
    ui.add_space(7.0);
    ui.label(tr("Namn"));
    ui.add(
        egui::TextEdit::singleline(&mut topo.name)
            .interactive(!info.guest)
            .desired_width(f32::INFINITY)
            .margin(egui::Margin::symmetric(8, 6))
            .hint_text(tr("Nätets namn")),
    );
    ui.add_space(4.0);
    ui.label(tr("Anteckningar"));
    ui.add(
        egui::TextEdit::multiline(&mut topo.notes)
            .interactive(!info.guest)
            .desired_width(f32::INFINITY)
            .desired_rows(6)
            .margin(egui::Margin::symmetric(8, 6))
            .hint_text(tr("Egna anteckningar om labben")),
    );
    heading(ui, tr("Kontroll av nätet"));
    let errors = info
        .problems
        .iter()
        .filter(|p| p.severity == Severity::Error)
        .count();
    let warnings = info.problems.len() - errors;
    if info.problems.is_empty() {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::Vec2::splat(15.0), egui::Sense::hover());
            let c = r.center();
            let color = if ui.visuals().dark_mode {
                Color32::from_rgb(99, 215, 162)
            } else {
                Color32::from_rgb(12, 118, 74)
            };
            ui.painter().circle_stroke(c, 7.0, egui::Stroke::new(1.4, color));
            ui.painter().add(egui::Shape::line(
                vec![
                    c - egui::vec2(3.5, 0.),
                    c + egui::vec2(-1., 2.5),
                    c + egui::vec2(3.5, -2.5),
                ],
                egui::Stroke::new(1.5, color),
            ));
            ui.colored_label(color, tr("Inga problem hittades"));
        });
    } else {
        let word = if warnings == 1 { "varning" } else { "varningar" };
        ui.label(trf(format!("{errors} fel, {warnings} {word}")));
        for p in info.problems.iter().take(6) {
            let (icon, c) = match p.severity {
                Severity::Error => (tr("Fel"), red(ui)),
                Severity::Warning => (tr("Varning"), yellow(ui)),
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(icon).color(c));
                ui.label(trl(&p.message));
            });
        }
        if info.problems.len() > 6 {
            ui.weak(tr("… se fliken Problem längst ner."));
        }
    }
    ui.add_space(10.0);
    ui.weak(tr("Välj en enhet eller kabel i ritytan för att ändra den."));
}

// ---------------------------------------------------------------------------
// Enhet

fn node_view(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(node) = topo.node(id) else {
        return;
    };
    let kind = node.kind;
    let ifnames = node_ifnames(topo, id);
    // Gränssnitten i kärnan och det routingprotokollen får när de slås på.
    let ospf_ifaces: Vec<String> = crate::frr::interfaces(topo, node)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let eigrp_nets = eigrp_section::suggested_networks(&crate::frr::interfaces(topo, node));
    let vrf_ifaces: Vec<(String, String)> = crate::vrf::ifaces(topo, node)
        .into_iter()
        .map(|x| (x.0, x.1))
        .collect();
    // Utan IPv4 härleds router-id:t; visas i fältet.
    let auto_router_id = crate::frr::router_id_hint(topo, node);
    let routing_defaults = crate::frr::Routing {
        ospf: Some(crate::frr::defaults(topo, node)),
        bgp: Some(crate::frr::bgp_defaults()),
        rip: Some(crate::frr::rip_defaults(topo, node)),
        isis: Some(crate::isis::defaults(topo, node)),
        evpn: Some(crate::evpn::Evpn::default()),
        bfd: None,
        mpls: Some(crate::mpls::defaults(topo, node)),
        pim: Some(crate::pim::Pim::default()),
        srv6: Some(crate::srv6::Srv6::default()),
        vrfs: Vec::new(),
    };
    // Webbservrarna i labbet som en lastbalanserare kan skicka trafik till.
    let candidates = balance::candidates(topo);
    let exchanges: Vec<String> = topo
        .nodes
        .iter()
        .filter(|n| crate::voip::is_pbx(n))
        .map(|n| n.name.clone())
        .collect();
    let roa_hints = crate::rpki::suggest(topo);
    let rpki_servers: Vec<String> = topo
        .nodes
        .iter()
        .filter(|x| crate::rpki::server_of(x).is_some())
        .map(|x| x.name.clone())
        .collect();
    let brokers: Vec<String> = topo
        .nodes
        .iter()
        .filter(|n| crate::iot::broker_service(n).is_some())
        .map(|n| n.name.clone())
        .collect();
    let plc_names: Vec<String> = crate::modbus::plcs(topo).iter().map(|n| n.name.clone()).collect();
    let filter_names: Vec<String> = topo
        .nodes
        .iter()
        .filter(|n| n.ns.modbus_filter.is_some())
        .map(|n| n.name.clone())
        .collect();
    // Enheterna som hör till den här mäklaren (för reglerna).
    let (mut sensors, mut actuators) = (Vec::new(), Vec::new());
    for d in crate::iot::devices_of(topo, node) {
        match d.ns.iot.as_ref().map(|c| c.kind) {
            Some(k) if k.is_sensor() => sensors.push(d.name.clone()),
            Some(k) => actuators.push((d.name.clone(), k)),
            None => {}
        }
    }
    let uses_v6 = topo.uses_ipv6(id);
    let switch_ports: Vec<String> = crate::span::switch_ports(topo, node)
        .into_iter()
        .map(|p| p.name)
        .collect();
    let snoop_suggestion = crate::snoop::suggest(topo, id);
    let mut copy_qemu = false;
    let mut copy_xml = false;
    let mut start_vm = false;
    let mut suggest_vm = false;
    let mut remove = false;

    let label = if node.appliance.is_none() {
        kind.label()
    } else {
        node.appliance.label()
    };
    title(ui, label);
    super::machines_win::node_choice(ui, topo, id);
    if let Some(n) = topo.node_mut(id) {
        egui::Grid::new(("node_grid", id))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Namn"));
                let old = n.name.clone();
                let field = ui.add(egui::TextEdit::singleline(&mut n.name).desired_width(190.0));
                crate::gui::watch_rename(ui.ctx(), &field, id, &old);
                ui.end_row();
                if label != kind.label() {
                    ui.label(tr("Sort"));
                    ui.label(tr(kind.label()));
                    ui.end_row();
                }
            });
        if crate::lldp::supported(kind) {
            ui.checkbox(&mut n.lldp, tr("LLDP (grannupptäckt)"))
                .on_hover_text(tr("lldpd på enheten: grannarna jämförs med ritningens kablar."));
        }
        if n.name.trim().is_empty() {
            ui.colored_label(red(ui), tr("Enheten måste ha ett namn."));
        } else if kind != NodeKind::Pc
            && n.name.len() > MAX_IFNAME
            && (kind.is_switch() || kind == NodeKind::Host)
        {
            ui.colored_label(
                yellow(ui),
                trf(format!("Namnet är längre än {MAX_IFNAME} tecken.")),
            );
        }
    }
    let ad_domains = ad_section::choices(topo);
    if let Some(n) = topo.node_mut(id) {
        ad_section::client_section(ui, n, id, &ad_domains, info, actions);
    }
    k8s_section::section(ui, topo, id, info, actions);
    if !info.guest {
        ssh_ui::section(ui, topo, id, info, actions);
    }
    flode_ui::section(ui, topo, id, info, actions);
    mat_ui::section(ui, topo, id, info, actions);
    portal_section::section(ui, topo, id, actions);
    sdwan_section::section(ui, topo, id, actions);
    siem_section::section(ui, topo, id, actions);
    if let Some(n) = topo.node_mut(id) {
        if kind == NodeKind::Container && n.container.k8s.is_none() && !n.container.grafana {
            live::container_section(ui, n, id, info, actions);
        }

        if n.ns.phone.is_some() {
            voip_section::phone_section(ui, n, id, &exchanges, actions);
        }
        if n.ns.iot.is_some() {
            iot_section::device_section(ui, n, id, &brokers, actions);
        }
        if !n.ns.services.is_empty()
            // En VM med ett nätverkssystem har ingen namnrymd att köra tjänster i.
            || n.system().is_none()
                && !matches!(
                    n.appliance,
                    Appliance::None | Appliance::Iptelefon | Appliance::Sensor | Appliance::Styrdon
                )
        {
            live::services_section(ui, n, id, &candidates, &roa_hints, info, actions, &ad_domains);
        }
        iot_section::broker_section(ui, n, id, &sensors, &actuators);
        if n.creates_netns() || n.kind.is_switch() {
            modbus_section::section(ui, n, id, &plc_names, &filter_names, actions);
        }
        if n.creates_netns() {
            live::client_section(ui, n, info, actions);
            dns_section::node_section(ui, n, info, actions);
        }

        if !n.ns.firewall_zones.is_empty()
            || !n.ns.firewall_rules.is_empty()
            || n.appliance == Appliance::Brandvagg
        {
            live::firewall_section(ui, n, id);
        }

        if kind.has_netns() {
            heading(ui, tr("Namnrymd"));
            ui.checkbox(&mut n.ns.forwarding, tr("Vidarebefordra IP-trafik (routing)"))
                .on_hover_text(tr(
                    "net.ipv4.ip_forward = 1. Utan det kastar enheten paket som inte är till den själv.",
                ));
            if n.ns.forwarding {
                ui.weak(tr(
                    "Routern minskar TTL med 1 för varje hopp. Det syns i en fångst och i traceroute.",
                ));
            }
            if kind == NodeKind::Host {
                ui.checkbox(&mut n.ns.in_root, tr("Värden är den här datorn (rotnamnrymden)"));
                if n.ns.in_root {
                    ui.weak(tr(
                        "Ingen namnrymd skapas. Gränssnitten hamnar direkt på datorn och routing och \
                         vidarebefordran på datorn rörs inte.",
                    ));
                }
            }
            ui.checkbox(&mut n.ns.disable_ipv6, tr("Stäng av IPv6"))
                .on_hover_text(tr(
                    "Ger renare fångster utan IPv6-grannupptäckt. Ta bort krysset för att använda IPv6.",
                ));
            if uses_v6 && n.ns.disable_ipv6 {
                ui.colored_label(
                    yellow(ui),
                    tr("Enheten har IPv6-inställningar, men IPv6 är avstängt."),
                );
                if ui.button(tr("Slå på IPv6")).clicked() {
                    n.ns.disable_ipv6 = false;
                }
            }
            egui::Grid::new(("gw_grid", id))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Gateway"));
                    ui.add(
                        egui::TextEdit::singleline(&mut n.ns.gateway)
                            .desired_width(190.0)
                            .hint_text(tr("t.ex. 10.10.110.1")),
                    );
                    ui.end_row();
                    ui.label(tr("IPv6-gateway"));
                    ui.add(
                        egui::TextEdit::singleline(&mut n.ns.gateway6)
                            .desired_width(190.0)
                            .hint_text(tr("t.ex. fd00:10::1")),
                    );
                    ui.end_row();
                    if kind == NodeKind::Host {
                        ui.label(tr("Brygga"));
                        ui.add(
                            egui::TextEdit::singleline(&mut n.ns.bridge)
                                .desired_width(190.0)
                                .hint_text("br0"),
                        );
                        ui.end_row();
                    }
                });

            // Routingtabell.
            ui.add_space(6.0);
            ui.label(RichText::new(tr("Rutter")).strong());
            let vrfs: Vec<String> = n.ns.vrfs.iter().map(|v| v.name.clone()).collect();
            let mut del = None;
            if !n.ns.routes.is_empty() {
                egui::Grid::new(("routes_grid", id))
                    .num_columns(if vrfs.is_empty() { 4 } else { 5 })
                    .spacing([4.0, 4.0])
                    .show(ui, |ui| {
                        ui.weak(tr("Mål"));
                        ui.weak(tr("Via"));
                        ui.weak(tr("Gränssnitt"));
                        if !vrfs.is_empty() {
                            ui.weak(tr("VRF"));
                        }
                        ui.end_row();
                        // Utan minsta bredd blir fälten bara så breda som rubrikerna.
                        for (i, r) in n.ns.routes.iter_mut().enumerate() {
                            ui.add(
                                egui::TextEdit::singleline(&mut r.dest)
                                    .desired_width(92.0)
                                    .min_size(egui::vec2(92.0, 0.0))
                                    .hint_text("10.0.1.0/24"),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut r.via)
                                    .desired_width(72.0)
                                    .min_size(egui::vec2(72.0, 0.0))
                                    .hint_text("10.0.0.1"),
                            );
                            dev_combo(ui, ("route_dev", id, i), &mut r.dev, &ifnames, 52.0);
                            if !vrfs.is_empty() {
                                vrf_combo(ui, ("route_vrf", id, i), &mut r.vrf, &vrfs, 40.0);
                            }
                            if ui.small_button("×").on_hover_text(tr("Ta bort rutten")).clicked() {
                                del = Some(i);
                            }
                            ui.end_row();
                        }
                    });
            }
            if let Some(i) = del {
                n.ns.routes.remove(i);
            }
            if ui.button(tr("+ Lägg till rutt")).clicked() {
                n.ns.routes.push(Route::default());
            }

            // VRF:er: skilda routingtabeller i samma enhet.
            if kind == NodeKind::Router || !n.ns.vrfs.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(tr("VRF")).strong());
                let buf = egui::Id::unique(("vrf_names", id));
                if let Some(names) = buf_edit(
                    ui,
                    buf,
                    &vrfs,
                    |v| v.join(", "),
                    |s| {
                        Some(
                            s.split(',')
                                .map(|x| x.trim().to_string())
                                .filter(|x| !x.is_empty())
                                .collect(),
                        )
                    },
                    "kund-a, kund-b",
                    145.0,
                ) {
                    crate::vrf::set_names(n, &names);
                }
                for (name, table) in crate::vrf::tables(n) {
                    ui.weak(trf(format!("{name}: tabell {table}")));
                }
                if !n.ns.vrfs.is_empty() {
                    ui.weak(tr("Välj VRF på varje gränssnitt (markera kabeln)."));
                }
            }

            routing::settings(
                ui,
                n,
                id,
                &ospf_ifaces,
                &routing_defaults,
                auto_router_id,
                &vrf_ifaces,
                &rpki_servers,
            );
            vrrp::settings(ui, n, id, &ospf_ifaces);
            eigrp_section::settings(ui, n, id, &ospf_ifaces, &eigrp_nets);
            hsrp_section::settings(ui, n, id, &ospf_ifaces);
            wan_ui::settings(ui, n, id, &ospf_ifaces);
            acl_ui::settings(ui, n, id, &ospf_ifaces);
            pppoe::settings(ui, n, id, &ospf_ifaces);
            tunnel::settings(ui, n, id, &ospf_ifaces);
            wifi::settings(ui, n, id);
            nat64_ui::settings(ui, n, id);

            if kind == NodeKind::Host {
                heading(ui, tr("VXLAN-tunnlar"));
                vxlan_list(ui, ("hvx", id), &mut n.ns.vxlans, &ifnames, true, false);
                ui.weak(tr(
                    "Tunneln kapslar in Ethernet i UDP och kopplas till värdens brygga.",
                ));
            }

            // Linux-routerns NAT och standardbrandvägg.
            if kind == NodeKind::Router || !n.ns.nat_iface.trim().is_empty() || !n.ns.forwards.is_empty() {
                heading(ui, tr("NAT och brandvägg"));
                egui::Grid::new(("nat_grid", id))
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(tr("WAN-gränssnitt"));
                        dev_combo(ui, ("nat_wan", id), &mut n.ns.nat_iface, &ifnames, 90.0);
                        ui.end_row();
                    });
                ui.checkbox(&mut n.ns.firewall, tr("Standardbrandvägg"))
                    .on_hover_text(tr(
                        "Släpper igenom etablerade förbindelser och trafik inifrån, och nekar in \
                         från WAN utom de vidarebefordrade portarna.",
                    ));
                ui.checkbox(&mut n.ns.nat66, tr("Maskera IPv6 (NAT66)"))
                    .on_hover_text(tr("Byter avsändarens IPv6-adress mot routerns WAN-adress."));
                ui.weak(tr(
                    "IPv6 behöver normalt ingen NAT; slå på det bara i labbar, eller när \
                     leverantören inte ger något prefix.",
                ));
                if n.ns.nat_iface.trim().is_empty() {
                    ui.weak(tr(
                        "Välj vilket gränssnitt som är WAN (ut mot internet). Utan det finns \
                         ingen NAT och ingen brandvägg.",
                    ));
                }

                ui.add_space(6.0);
                ui.label(RichText::new(tr("Portvidarebefordran")).strong());
                ui.weak(tr(
                    "En port på WAN-sidan skickas (DNAT) till en dator bakom routern, på en IPv4- \
                     eller IPv6-adress. Port 0 som intern port betyder samma port.",
                ));
                let mut fdel = None;
                if !n.ns.forwards.is_empty() {
                    egui::Grid::new(("fwd_grid", id))
                        .num_columns(5)
                        .spacing([4.0, 4.0])
                        .show(ui, |ui| {
                            ui.weak(tr("Protokoll"));
                            ui.weak(tr("WAN-port"));
                            ui.weak(tr("Till adress"));
                            ui.weak(tr("Port"));
                            ui.end_row();
                            for (i, f) in n.ns.forwards.iter_mut().enumerate() {
                                egui::ComboBox::from_id_salt(("fwd_proto", id, i))
                                    .width(64.0)
                                    .selected_text(tr(f.proto.label()))
                                    .show_ui(ui, |ui| {
                                        for p in ForwardProto::ALL {
                                            ui.selectable_value(&mut f.proto, p, tr(p.label()));
                                        }
                                    });
                                ui.add(egui::DragValue::new(&mut f.external).range(0..=65535))
                                    .on_hover_text(tr("Porten på WAN-sidan"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.to)
                                        .desired_width(105.0)
                                        .hint_text("10.0.0.10")
                                        .char_limit(45),
                                );
                                ui.add(egui::DragValue::new(&mut f.internal).range(0..=65535))
                                    .on_hover_text(tr("0 = samma port som på WAN-sidan"));
                                if ui.small_button("×").on_hover_text(tr("Ta bort porten")).clicked() {
                                    fdel = Some(i);
                                }
                                ui.end_row();
                            }
                        });
                }
                if let Some(i) = fdel {
                    n.ns.forwards.remove(i);
                }
                if ui.button(tr("+ Lägg till port")).clicked() {
                    n.ns.forwards.push(ForwardPort::default());
                }
            }

            heading(ui, tr("Brandvägg (nftables)"));
            ui.add(
                egui::TextEdit::multiline(&mut n.ns.nft)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(6)
                    .hint_text("table inet filter { ... }"),
            );
            if ui
                .button(tr("Infoga exempel"))
                .on_hover_text(tr("En minimal tabell som släpper igenom all vidarebefordran"))
                .clicked()
            {
                if !n.ns.nft.trim().is_empty() && !n.ns.nft.ends_with('\n') {
                    n.ns.nft.push('\n');
                }
                n.ns.nft.push_str(NFT_EXAMPLE);
            }
            ui.weak(tr("Reglerna läses in med nft -f när nätet byggs."));
        }

        if kind.is_switch() {
            heading(ui, tr("Switch"));
            stp_switch_fields(ui, id, kind, &mut n.switch);
            if kind == NodeKind::Switch {
                ui.weak(tr(
                    "En Linuxbrygga i värdens namnrymd. VLAN ställs in på varje port nedan.",
                ));
            } else {
                ui.weak(tr("En Open vSwitch-brygga. VLAN ställs in på varje port nedan."));
            }
            dot1x_fields(ui, n);
            super::inspector_switch::mirror_fields(
                ui,
                id,
                kind,
                &mut n.switch.mirrors,
                &switch_ports,
                info,
                actions,
            );
            super::inspector_switch::vlan_name_fields(ui, n);
            super::inspector_switch::snooping_fields(ui, n, &switch_ports, &snoop_suggestion, info, actions);
            mcast_ui::switch_fields(ui, n, &switch_ports, info, actions);
            ui.add_space(6.0);
            ui.label(RichText::new(tr("VXLAN-tunnlar")).strong());
            vxlan_list(
                ui,
                ("svx", id),
                &mut n.switch.vxlans,
                &[],
                false,
                kind == NodeKind::OvsSwitch,
            );
            ui.weak(tr(
                "Varje tunnel blir en port i switchen. Adresserna hör till datorn själv.",
            ));
        }

        if kind == NodeKind::Vm {
            vm_section(
                ui,
                n,
                info,
                actions,
                &mut start_vm,
                &mut copy_qemu,
                &mut copy_xml,
                &mut suggest_vm,
            );
        }
        if kind == NodeKind::Azure {
            azure_section(ui, n, info, actions, &mut suggest_vm);
        }
        if kind == NodeKind::Aws {
            aws_section::section(ui, n, info, actions, &mut suggest_vm);
        }
        if kind == NodeKind::External {
            heading(ui, tr("Befintligt gränssnitt"));
            ui.weak(
                tr("Namnet ska vara ett gränssnitt som redan finns på datorn, t.ex. virbr0, vnet0, vboxnet0 eller eth1. \
                 Det kopplas in som en port i switchen det är kabeln dras till."),
            );
        }
    }

    if suggest_vm {
        let sug = topo
            .links_of(id)
            .next()
            .map(|l| l.id)
            .and_then(|l| addressing::suggest(topo, l, id));
        if let (Some(a), Some(n)) = (sug, topo.node_mut(id)) {
            if let Some(addrs) = n.cloud_addrs_mut() {
                *addrs = vec![a];
            } else {
                n.vm.addrs = vec![a];
            }
        }
    }

    live::dhcp_section(ui, topo, id, info, actions);
    live::tables_section(ui, topo, id, info, actions);
    routing::live_section(ui, topo, id, info, actions);
    srv6_ui::live_section(ui, topo, id, info, actions);
    pd_ui::live_section(ui, topo, id, info, actions);
    vrrp::live_section(ui, topo, id, info, actions);
    eigrp_section::live_section(ui, topo, id, info, actions);
    hsrp_section::live_section(ui, topo, id, info, actions);
    wan_ui::live_section(ui, topo, id, info, actions);
    pppoe::live_section(ui, topo, id, info, actions);
    tunnel::live_section(ui, topo, id, info, actions);
    nat64_ui::live_section(ui, topo, id, info, actions);
    wifi::live_section(ui, topo, id, info, actions);
    live::nat_section(ui, topo, id, info, actions);
    live::firewall_live_section(ui, topo, id, info, actions);
    acl_ui::live_section(ui, topo, id, info, actions);
    live::stp_section(ui, topo, id, info, actions);
    live::lldp_section(ui, topo, id, info, actions);
    live::mac_section(ui, topo, id, info, actions);

    // Gränssnitt.
    heading(ui, tr("Gränssnitt"));
    let link_ids: Vec<LinkId> = topo.links_of(id).map(|l| l.id).collect();
    if link_ids.is_empty() {
        ui.weak(tr("Inga kablar är dragna till enheten."));
    }
    for lid in link_ids {
        // En accesspunkts trådlösa datorer är inga portar med inställningar.
        if wifi::is_shared_end(topo, lid, id) {
            wifi::client_row(ui, topo, id, lid, info, actions);
            continue;
        }
        let title = end_title(topo, lid, id, true);
        end_editor(ui, topo, lid, id, info, &title, true, actions);
    }

    ui.add_space(10.0);
    if topo.node(id).is_some_and(|n| crate::ios::has_cli(n.kind))
        && ui
            .button(tr("Kommandorad"))
            .on_hover_text(tr("Kommandorad (IOS-lik)"))
            .clicked()
    {
        actions.push(InspectorAction::Kommandorad(id));
    }
    if ui.button(tr("Ta bort enheten")).clicked() {
        remove = true;
    }

    if start_vm {
        actions.push(InspectorAction::StartVm(id));
    }
    if copy_qemu {
        match plan::qemu_argv(topo, id) {
            Some(mut argv) => {
                if let Some(ns) = topo.node_ns(id) {
                    let mut pre: Vec<String> = ["sudo", "ip", "netns", "exec"].map(String::from).to_vec();
                    pre.push(ns);
                    pre.append(&mut argv);
                    argv = pre;
                }
                actions.push(InspectorAction::Copy {
                    text: plan::cmd_line(&argv),
                    what: tr("QEMU-kommandot"),
                });
            }
            None => actions.push(InspectorAction::Notice(
                tr("Dra en kabel till VM:en först.").into(),
            )),
        }
    }
    if copy_xml {
        match plan::libvirt_xml(topo, id) {
            Some(x) => actions.push(InspectorAction::Copy {
                text: x,
                what: "libvirt-XML:en",
            }),
            None => actions.push(InspectorAction::Notice(
                tr("Dra en kabel till VM:en först.").into(),
            )),
        }
    }
    if remove {
        actions.push(InspectorAction::RemoveNode(id));
    }
}

// ---------------------------------------------------------------------------
// Kabel

fn link_view(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: LinkId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some((a, b)) = topo.link(id).map(|l| (l.a.node, l.b.node)) else {
        return;
    };
    let radio = topo.link(id).is_some_and(Link::is_radio);
    title(ui, if radio { tr("Trådlös länk") } else { tr("Kabel") });
    wifi::link_settings(ui, topo, id);
    let radio = topo.link(id).is_some_and(Link::is_radio);
    if !radio {
        bond_fields(ui, topo, id);
        live::bond_status(ui, topo, id, info, actions);
    }
    for node in [a, b] {
        // Accesspunktens ände av en trådlös länk har inget att ställa in.
        if !wifi::is_shared_end(topo, id, node) {
            let title = end_title(topo, id, node, false);
            end_editor(ui, topo, id, node, info, &title, false, actions);
        }
    }
    if !radio {
        macsec_section::fields(ui, topo, id);
        live::macsec_status(ui, topo, id, info, actions);
        netem_fields(ui, topo, id);
        live::netem_status(ui, topo, id, info, actions);
    }
    ui.add_space(10.0);
    if ui.button(tr("Ta bort kabeln")).clicked() {
        actions.push(InspectorAction::RemoveLink(id));
    }
}

/// Länkaggregering: alla kablar mellan samma två enheter blir ett bond.
fn bond_fields(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId) {
    if let Some(g) = bond::group_of(topo, id)
        && let Some(second) = g.second
    {
        dual_fields(ui, topo, id, &g, second);
        return;
    }
    pair_fields(ui, topo, id);
    dual_choice(ui, topo, id);
}

/// En grupp mot två switchar: byt läge eller lös upp den.
fn dual_fields(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId, g: &bond::Group, second: NodeId) {
    let name = |n: NodeId| topo.node(n).map(|n| n.name.clone()).unwrap_or_default();
    let (h, one, two) = (name(g.a), name(g.b), name(second));
    let mut mode = Some(g.mode);
    heading(ui, tr("Länkaggregering"));
    let text = |m: Option<BondMode>| m.map_or(tr("av"), |m| tr(m.label()));
    egui::ComboBox::from_id_salt(("bond", id))
        .selected_text(text(mode))
        .show_ui(ui, |ui| {
            for m in std::iter::once(None).chain(BondMode::ALL.map(Some)) {
                ui.selectable_value(&mut mode, m, text(m));
            }
        });
    ui.weak(trf(format!(
        "{h} mot två switchar, {one} och {two}. Adresser och VLAN på {h} ligger på bondet."
    )));
    if g.mode == BondMode::Lacp {
        ui.weak(trf(format!(
            "{one} och {two} behöver en kabel direkt mellan sig."
        )));
    }
    if mode != Some(g.mode) {
        let _ = bond::set_dual(topo, g.a, g.b, second, mode);
    }
}

/// Erbjuder att bonda kabeln tillsammans med en kabel till en annan switch.
fn dual_choice(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId) {
    let choices = bond::dual_choices(topo, id);
    if choices.is_empty() {
        return;
    }
    let name = |n: NodeId| topo.node(n).map(|n| n.name.clone()).unwrap_or_default();
    let mut pick = None;
    egui::ComboBox::from_id_salt(("mlag", id))
        .selected_text(tr("Mot två switchar"))
        .show_ui(ui, |ui| {
            for (h, s1, s2) in &choices {
                for m in BondMode::ALL {
                    let label = trf(format!(
                        "{}: {} tillsammans med kabeln till {}",
                        name(*h),
                        m.label(),
                        name(*s2)
                    ));
                    if ui.selectable_label(false, label).clicked() {
                        pick = Some((*h, *s1, *s2, m));
                    }
                }
            }
        });
    if let Some((h, s1, s2, m)) = pick {
        // Valen kommer från kablar som finns, så det går alltid.
        let _ = bond::set_dual(topo, h, s1, s2, Some(m));
    }
}

fn pair_fields(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId) {
    let Some(l) = topo.link(id) else { return };
    let (a, b, mut mode) = (l.a.node, l.b.node, l.bond);
    let cables = topo.links_of(a).filter(|l| l.other(a) == b).count();
    if mode.is_none() && (cables < 2 || !bond::can_bond(topo, a, b)) {
        return;
    }
    let before = mode;
    heading(ui, tr("Länkaggregering"));
    let text = |m: Option<BondMode>| m.map_or(tr("av"), |m| tr(m.label()));
    egui::ComboBox::from_id_salt(("bond", id))
        .selected_text(text(mode))
        .show_ui(ui, |ui| {
            for m in std::iter::once(None).chain(BondMode::ALL.map(Some)) {
                ui.selectable_value(&mut mode, m, text(m));
            }
        });
    ui.weak(trf(format!(
        "Gäller alla {cables} kablar mellan enheterna. Adresser och VLAN ligger på bondet."
    )));
    if mode != before {
        // Går bara att slå på med minst två kablar; valet visas inte annars.
        let _ = bond::set(topo, a, b, mode);
    }
}

/// En av de andra kablarna i ett bond: bara av och på, resten hör till bondet.
fn member_editor(ui: &mut egui::Ui, topo: &mut Topology, lid: LinkId, node: NodeId, title: &str) {
    let name = topo.node(node).map(|n| n.name.clone()).unwrap_or_default();
    ui.label(RichText::new(title).strong());
    ui.weak(tr(
        "Ingår i ett bond. Adresser och VLAN ställs in på bondets första kabel.",
    ));
    if let Some(l) = topo.link_mut(lid) {
        let ep = if l.a.node == node { &mut l.a } else { &mut l.b };
        ui.checkbox(
            &mut ep.iface.up,
            trf(format!("{} på {name} är på", ep.iface.name)),
        );
    }
}

/// Kabelns egenskaper (netem), samma åt båda hållen.
fn netem_fields(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId) {
    let Some(l) = topo.link(id) else { return };
    let mut n = l.netem.unwrap_or_default();
    let external = [l.a.node, l.b.node]
        .iter()
        .any(|x| topo.node(*x).is_some_and(|x| x.kind == NodeKind::External));
    let one_way = [l.a.node, l.b.node].iter().any(|x| {
        topo.node(*x)
            .is_some_and(|x| x.kind == NodeKind::Vm || x.kind.is_cloud())
    });
    heading(ui, tr("Kabelegenskaper"));
    if external {
        ui.weak(tr(
            "Kan inte sättas: Nätlabb lägger aldrig en kö på datorns egna gränssnitt.",
        ));
        if n.is_empty() {
            return;
        }
    } else if one_way {
        ui.weak(tr("Gäller bara trafiken mot den virtuella maskinen."));
    } else {
        ui.weak(tr(
            "Gäller åt båda hållen: 20 ms fördröjning ger 40 ms tur och retur.",
        ));
    }
    let before = n;
    let number = |max: u32| {
        move |s: &str| {
            let s = s.trim();
            if s.is_empty() {
                return Some(0);
            }
            s.parse::<u32>().ok().filter(|v| *v <= max)
        }
    };
    let shown = |v: &u32| if *v == 0 { String::new() } else { v.to_string() };
    egui::Grid::new(("netem_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            let row = |ui: &mut egui::Ui,
                       label: &str,
                       key: &str,
                       value: &mut u32,
                       to_text: &dyn Fn(&u32) -> String,
                       parse: &dyn Fn(&str) -> Option<u32>| {
                ui.label(label);
                let eid = egui::Id::unique((key, id));
                if let Some(v) = buf_edit(ui, eid, value, to_text, parse, "ingen", 120.0) {
                    *value = v;
                }
                ui.end_row();
            };
            let delay = number(netem::DELAY_MAX);
            row(
                ui,
                tr("Fördröjning (ms)"),
                "delay",
                &mut n.delay_ms,
                &shown,
                &delay,
            );
            row(ui, tr("Jitter (ms)"), "jitter", &mut n.jitter_ms, &shown, &delay);
            row(
                ui,
                tr("Paketförlust (%)"),
                "loss",
                &mut n.loss_hundredths,
                &|v| {
                    if *v == 0 {
                        String::new()
                    } else {
                        netem::percent(*v)
                    }
                },
                &netem::parse_percent,
            );
            let rate = number(netem::RATE_MAX);
            row(
                ui,
                tr("Bandbredd (kbit/s)"),
                "rate",
                &mut n.rate_kbit,
                &shown,
                &rate,
            );
        });
    if n != before
        && let Some(l) = topo.link_mut(id)
    {
        l.netem = (!n.is_empty()).then_some(n);
    }
}

fn end_title(topo: &Topology, lid: LinkId, node: NodeId, show_peer: bool) -> String {
    let Some(l) = topo.link(lid) else {
        return String::new();
    };
    let Some((own, peer)) = l.ends_for(node) else {
        return String::new();
    };
    let node_name = topo.node(node).map(|n| n.name.as_str()).unwrap_or("?");
    let peer_name = topo.node(peer.node).map(|n| n.name.as_str()).unwrap_or("?");
    // Ett nätverkssystem visar portens namn i systemet.
    if let Some(sys) = topo.node(node).and_then(|n| n.system()) {
        let i = crate::vmsys::ports(topo, node)
            .iter()
            .position(|p| p.0 == lid)
            .unwrap_or_default();
        let port = sys.port_name(i);
        return if show_peer {
            format!("{port}  -  {peer_name}")
        } else {
            format!("{node_name}: {port}")
        };
    }
    let ifname = topo
        .placement(own, peer)
        .map(|p| p.ifname)
        .unwrap_or_else(|| own.iface.name.clone());
    if show_peer {
        format!("{ifname}  -  {peer_name}")
    } else {
        format!("{node_name}: {ifname}")
    }
}

/// Numret på porten i switch säkerhetsordning, om den har port security.
fn ps_index(topo: &Topology, node: NodeId, kind: NodeKind, ifname: &str) -> Option<usize> {
    if !kind.is_switch() {
        return None;
    }
    let n = topo.node(node)?;
    crate::portsecurity::secured_ports(topo, n)
        .iter()
        .position(|p| p.ifname == ifname)
}

/// Redigerar ena änden av en kabel. `delegate`: för en VM/ett kort, visa den
/// andra ändens inställningar (som är de som gäller).
#[allow(clippy::too_many_arguments)]
fn end_editor(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    lid: LinkId,
    node: NodeId,
    info: &InspectorInfo<'_>,
    title: &str,
    delegate: bool,
    actions: &mut Vec<InspectorAction>,
) {
    if topo.node(node).is_some_and(|n| n.system().is_some()) {
        egui::CollapsingHeader::new(RichText::new(title).strong())
            .id_salt(("end", lid, node))
            .default_open(true)
            .show(ui, |ui| super::inspector_vmsys::port(ui, topo, lid, node));
        return;
    }
    if bond::part_of(topo, lid, node).is_some_and(|p| p.primary() != lid) {
        member_editor(ui, topo, lid, node, title);
        return;
    }
    let Some(l) = topo.link(lid) else { return };
    let Some((own, peer)) = l.ends_for(node) else {
        return;
    };
    let own_place = topo.placement(own, peer);
    let peer_place = topo.placement(peer, own);
    let peer_node = peer.node;
    let own_kind = topo.node(node).map(|n| n.kind).unwrap_or(NodeKind::Pc);
    let peer_kind = topo.node(peer_node).map(|n| n.kind).unwrap_or(NodeKind::Pc);
    let peer_name = topo.node(peer_node).map(|n| n.name.clone()).unwrap_or_default();
    let own_vrfs = vrf_names(topo, node);
    let peer_vrfs = vrf_names(topo, peer_node);
    let own_ifname = own_place
        .as_ref()
        .map(|p| p.ifname.clone())
        .unwrap_or_else(|| own.iface.name.clone());
    let peer_ifname = peer_place
        .as_ref()
        .map(|p| p.ifname.clone())
        .unwrap_or_else(|| peer.iface.name.clone());
    let own_br = topo.node(node).map(|n| n.name.clone()).unwrap_or_default();
    let peer_br = topo.node(peer_node).map(|n| n.name.clone()).unwrap_or_default();
    let stp_on = |n: NodeId| topo.node(n).is_some_and(|n| n.kind.is_switch() && n.switch.stp);
    let (own_stp, peer_stp) = (stp_on(node), stp_on(peer_node));
    let own_ps_index = ps_index(topo, node, own_kind, &own_ifname);
    let dot1x_index = |id: NodeId, ifname: &str| {
        topo.node(id)
            .and_then(|n| crate::dot1x::ports(topo, n).iter().position(|p| p == ifname))
    };
    // 802.1X på ett bond gäller bondets gränssnitt, inte den första kabeln.
    let group = bond::group_of(topo, lid);
    let dot1x_name = |id: NodeId, ifname: &str| match &group {
        Some(g) => bond::iface_name(topo, id, g.primary()),
        None => ifname.to_string(),
    };
    let own_dot1x_ifname = dot1x_name(node, &own_ifname);
    let peer_dot1x_ifname = dot1x_name(peer_node, &peer_ifname);
    let own_dot1x_index = dot1x_index(node, &own_dot1x_ifname);
    let peer_dot1x_index = dot1x_index(peer_node, &peer_dot1x_ifname);
    let peer_ps_index = ps_index(topo, peer_node, peer_kind, &peer_ifname);

    egui::CollapsingHeader::new(RichText::new(title).strong())
        .id_salt(("end", lid, node))
        .default_open(true)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let tip = tr("Öppnar kabeln i Wireshark på den här enhetens ände. Kräver ett byggt nät.");
                if ui
                    .add_enabled(info.applied, egui::Button::new(tr("Öppna i Wireshark")))
                    .on_hover_text(tip)
                    .on_disabled_hover_text(tr("Bygg nätet först."))
                    .clicked()
                {
                    actions.push(InspectorAction::OpenWireshark {
                        link: lid,
                        node: Some(node),
                    });
                }
                if ui
                    .add_enabled(info.applied, egui::Button::new(tr("Fånga till PCAP-fil…")))
                    .on_hover_text(tr("Sparar trafiken på den här änden i en .pcap-fil."))
                    .on_disabled_hover_text(tr("Bygg nätet först."))
                    .clicked()
                {
                    actions.push(InspectorAction::CapturePcap {
                        link: lid,
                        node: Some(node),
                    });
                }
            });
            let Some(l) = topo.link_mut(lid) else { return };
            let (own, peer) = ends_mut(l, node);
            if own_kind.is_single_iface() {
                ui.horizontal(|ui| {
                    ui.label(if own_kind == NodeKind::Vm {
                        tr("TAP-namn")
                    } else {
                        tr("Gränssnitt")
                    });
                    ui.add(egui::TextEdit::singleline(&mut own.iface.name).desired_width(150.0));
                });
                if own.iface.name.len() > MAX_IFNAME {
                    ui.colored_label(red(ui), trf(format!("Högst {MAX_IFNAME} tecken.")));
                }
                if delegate {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(trf(format!("Inställningar på andra sidan ({peer_name})")))
                            .italics()
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.weak(tr(
                        "Adresser, brygga och VLAN gäller på switchens eller datorns ände av kabeln.",
                    ));
                    let parent = peer_place
                        .as_ref()
                        .map(|p| p.ifname.clone())
                        .unwrap_or_else(|| peer.iface.name.clone());
                    iface_fields(
                        ui,
                        (lid, peer_node),
                        &mut peer.iface,
                        peer_kind,
                        false,
                        &parent,
                        &peer_vrfs,
                    );
                    status_block(ui, info, peer_place.as_ref());
                    qos_ui::qos_status(ui, &peer.iface, peer_place.as_ref(), info, actions);
                    if peer_stp {
                        stp_port_fields(ui, (lid, peer_node), &mut peer.iface);
                    }
                    if peer_kind.is_switch() {
                        live::port_security_section(
                            ui,
                            &mut peer.iface,
                            peer_kind,
                            peer_node,
                            &peer_br,
                            &peer_ifname,
                            peer_ps_index,
                            info,
                            actions,
                        );
                    }
                    if peer.iface.dot1x || peer.iface.eap.is_some() {
                        live::dot1x_status(
                            ui,
                            peer_node,
                            &peer_dot1x_ifname,
                            peer_dot1x_index,
                            peer.iface.dot1x,
                            info,
                            actions,
                        );
                    }
                } else {
                    ui.weak(tr(
                        "Adresser, brygga och VLAN ställs in på andra änden av kabeln.",
                    ));
                }
            } else {
                let parent = own_place
                    .as_ref()
                    .map(|p| p.ifname.clone())
                    .unwrap_or_else(|| own.iface.name.clone());
                iface_fields(
                    ui,
                    (lid, node),
                    &mut own.iface,
                    own_kind,
                    !peer_kind.is_single_iface(),
                    &parent,
                    &own_vrfs,
                );
                status_block(ui, info, own_place.as_ref());
                qos_ui::qos_status(ui, &own.iface, own_place.as_ref(), info, actions);
                if own_stp {
                    stp_port_fields(ui, (lid, node), &mut own.iface);
                }
                if own_kind.is_switch() {
                    live::port_security_section(
                        ui,
                        &mut own.iface,
                        own_kind,
                        node,
                        &own_br,
                        &own_ifname,
                        own_ps_index,
                        info,
                        actions,
                    );
                }
                if own.iface.dot1x || own.iface.eap.is_some() {
                    live::dot1x_status(
                        ui,
                        node,
                        &own_dot1x_ifname,
                        own_dot1x_index,
                        own.iface.dot1x,
                        info,
                        actions,
                    );
                }
            }
        });
}

/// Switchens management för 802.1X.
fn dot1x_fields(ui: &mut egui::Ui, n: &mut Node) {
    ui.add_space(6.0);
    let mut on = n.switch.dot1x.is_some();
    if ui
        .checkbox(&mut on, tr("802.1X mot en RADIUS-server"))
        .on_hover_text(tr(
            "Switchens management får en egen adress i nätet. Slå sedan på 802.1X på portarna",
        ))
        .changed()
    {
        n.switch.dot1x = on.then(Dot1x::default);
    }
    let Some(d) = n.switch.dot1x.as_mut() else {
        return;
    };
    egui::Grid::new(("dot1x_grid", n.id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Managementadress"));
            ui.add(
                egui::TextEdit::singleline(&mut d.address)
                    .desired_width(150.0)
                    .hint_text("10.0.0.250/24"),
            );
            ui.end_row();
            ui.label(tr("RADIUS-server"));
            ui.add(
                egui::TextEdit::singleline(&mut d.server)
                    .desired_width(150.0)
                    .hint_text("10.0.0.10"),
            );
            ui.end_row();
            ui.label(tr("Delad hemlighet"));
            ui.add(
                egui::TextEdit::singleline(&mut d.secret)
                    .desired_width(150.0)
                    .password(true)
                    .hint_text(crate::radius::DEFAULT_SECRET),
            );
            ui.end_row();
            ui.label(tr("Management-VLAN"));
            let mut vlan = d.vlan.unwrap_or(0);
            if ui
                .add(egui::DragValue::new(&mut vlan).range(0..=4094))
                .on_hover_text(tr("0 = bryggans vanliga VLAN"))
                .changed()
            {
                d.vlan = (vlan != 0).then_some(vlan);
            }
            ui.end_row();
        });
}

/// MAC-inloggning, gäst-VLAN och nekad-VLAN på en port med 802.1X.
fn nac_fields(ui: &mut egui::Ui, iface: &mut Iface) {
    let mut nac = iface.nac.clone().unwrap_or_default();
    ui.label("");
    ui.checkbox(&mut nac.mab, tr("Tillåt MAC-inloggning"))
        .on_hover_text(tr(
            "För skrivare, kameror och telefoner utan 802.1X. MAC-adressen går att härma",
        ));
    ui.end_row();
    for (label, value, hover) in [
        (
            "Gäst-VLAN",
            &mut nac.guest_vlan,
            "När ingen svarar på 802.1X och MAC-adressen inte godkänns. 0 = spärrad",
        ),
        (
            "Nekad-VLAN",
            &mut nac.fail_vlan,
            "Efter en nekad inloggning. 0 = spärrad",
        ),
    ] {
        ui.label(tr(label));
        live::vlan_value(ui, value, tr(hover));
        ui.end_row();
    }
    if nac.mab || nac.guest_vlan.is_some() {
        ui.label(tr("Vänta (s)"));
        let mut w = nac.wait.unwrap_or(crate::nac::DEFAULT_WAIT);
        if ui
            .add(egui::DragValue::new(&mut w).range(crate::nac::WAIT_RANGE))
            .on_hover_text(tr("Så länge väntar switchen på 802.1X"))
            .changed()
        {
            nac.wait = (w != crate::nac::DEFAULT_WAIT).then_some(w);
        }
        ui.end_row();
    }
    iface.nac = (!nac.is_empty()).then_some(nac);
}

/// Spanning tree på en switch.
fn stp_switch_fields(ui: &mut egui::Ui, id: NodeId, kind: NodeKind, s: &mut SwitchConfig) {
    ui.checkbox(&mut s.qinq, tr("Operatörsswitch (QinQ)"))
        .on_hover_text(tr(
            "802.1ad: accessportarna blir kundportar som lägger på en yttre tagg och släpper \
             igenom kundens egna VLAN. Trunkarna bär den yttre taggen.",
        ));
    ui.checkbox(&mut s.stp, tr("Spanning tree (STP)"))
        .on_hover_text(tr("Förhindrar slingor om kablarna bildar en ring."));
    if !s.stp {
        return;
    }
    ui.checkbox(&mut s.rstp, tr("Rapid spanning tree (RSTP)"))
        .on_hover_text(if kind == NodeKind::OvsSwitch {
            tr("Byter väg på några sekunder i stället för en halv minut.")
        } else {
            tr("Byter väg på några sekunder i stället för en halv minut. \
             På en Linuxbrygga sköter en tjänst i Nätlabb portarna.")
        });
    if s.rstp && kind == NodeKind::Switch {
        mstp_fields(ui, id, s);
    } else {
        s.mstp = None;
    }
    egui::Grid::new(("stp_fields", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Bryggprioritet"));
            let label = |p: Option<u16>| p.map_or(tr("standard (32768)").into(), |p| p.to_string());
            egui::ComboBox::from_id_salt(("stp_priority", id))
                .selected_text(label(s.priority))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut s.priority, None, label(None));
                    for p in (0..=crate::stp::PRIORITY_MAX).step_by(crate::stp::PRIORITY_STEP.into()) {
                        ui.selectable_value(&mut s.priority, Some(p), label(Some(p)));
                    }
                })
                .response
                .on_hover_text(tr("Switchen med lägst prioritet blir rot."));
            ui.end_row();
            ui.label(tr("Forward delay (s)"));
            let mut d = s.forward_delay.unwrap_or(15);
            if ui
                .add(egui::DragValue::new(&mut d).range(crate::stp::FORWARD_DELAY))
                .on_hover_text(tr(
                    "Hur länge en port lyssnar och lär sig innan den öppnas. Standard 15.",
                ))
                .changed()
            {
                s.forward_delay = (d != 15).then_some(d);
            }
            ui.end_row();
        });
}

/// MSTP: regionen och instanserna.
fn mstp_fields(ui: &mut egui::Ui, id: NodeId, s: &mut SwitchConfig) {
    let mut on = s.mstp.is_some();
    if ui
        .checkbox(&mut on, tr("Flera instanser (MSTP)"))
        .on_hover_text(tr(
            "Olika VLAN får olika träd. Alla switchar i regionen ska ha samma namn, revision och VLAN.",
        ))
        .changed()
    {
        s.mstp = on.then(|| Mstp {
            region: "natlabb".into(),
            revision: 1,
            instances: Vec::new(),
        });
    }
    let Some(m) = &mut s.mstp else { return };
    egui::Grid::new(("mstp_region", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Region"));
            ui.add(egui::TextEdit::singleline(&mut m.region).desired_width(130.0));
            ui.end_row();
            ui.label(tr("Revision"));
            ui.add(egui::DragValue::new(&mut m.revision));
            ui.end_row();
        });
    let mut remove = None;
    for (k, i) in m.instances.iter_mut().enumerate() {
        egui::Grid::new(("msti", id, k))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Instans"));
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(&mut i.id).range(1..=4094));
                    if ui.small_button(tr("Ta bort")).clicked() {
                        remove = Some(k);
                    }
                });
                ui.end_row();
                ui.label(tr("VLAN"));
                // Texten ligger kvar medan man skriver, så att kommatecknet
                // inte försvinner.
                let key = ui.make_persistent_id(("msti_vlans", id, k));
                let mut text = ui
                    .data(|d| d.get_temp::<String>(key))
                    .unwrap_or_else(|| i.vlans.iter().map(u16::to_string).collect::<Vec<_>>().join(", "));
                let r = ui.add(egui::TextEdit::singleline(&mut text).desired_width(130.0));
                if r.changed() {
                    i.vlans = text.split(',').filter_map(|v| v.trim().parse().ok()).collect();
                }
                if r.has_focus() {
                    ui.data_mut(|d| d.insert_temp(key, text));
                } else {
                    ui.data_mut(|d| d.remove::<String>(key));
                }
                ui.end_row();
                ui.label(tr("Prioritet"));
                let label = |p: Option<u16>| p.map_or(tr("standard (32768)").into(), |p| p.to_string());
                egui::ComboBox::from_id_salt(("msti_priority", id, k))
                    .selected_text(label(i.priority))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut i.priority, None, label(None));
                        for p in (0..=crate::stp::PRIORITY_MAX).step_by(crate::stp::PRIORITY_STEP.into()) {
                            ui.selectable_value(&mut i.priority, Some(p), label(Some(p)));
                        }
                    });
                ui.end_row();
            });
    }
    if let Some(k) = remove {
        m.instances.remove(k);
    }
    if m.instances.len() < crate::mstp::MAX_INSTANCES && ui.button(tr("Lägg till instans")).clicked() {
        let next = m.instances.iter().map(|i| i.id).max().unwrap_or(0) + 1;
        m.instances.push(Instance {
            id: next,
            ..Instance::default()
        });
    }
}

/// Portens kostnad och prioritet i spanning tree.
fn stp_port_fields(ui: &mut egui::Ui, key: (LinkId, NodeId), iface: &mut Iface) {
    egui::Grid::new(("stp_port", key))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("STP-kostnad"));
            let mut c = iface.stp_cost.unwrap_or(0);
            if ui
                .add(routing::auto(&mut c, 65535, "auto"))
                .on_hover_text(tr(
                    "Vägen med lägst kostnad till roten används. Auto: efter hastigheten.",
                ))
                .changed()
            {
                iface.stp_cost = (c > 0).then_some(c);
            }
            ui.end_row();
            ui.label(tr("STP-prioritet"));
            let mut p = iface.stp_priority.unwrap_or(128);
            if ui
                .add(
                    egui::DragValue::new(&mut p)
                        .range(0..=crate::stp::PORT_PRIORITY_MAX)
                        .speed(1.0),
                )
                .on_hover_text(tr(
                    "Avgör mellan två kablar till samma switch. Steg om 16, standard 128.",
                ))
                .changed()
            {
                let p = p - p % crate::stp::PORT_PRIORITY_STEP;
                iface.stp_priority = (p != 128).then_some(p);
            }
            ui.end_row();
        });
}

fn iface_fields(
    ui: &mut egui::Ui,
    key: (LinkId, NodeId),
    iface: &mut Iface,
    owner: NodeKind,
    name_editable: bool,
    parent: &str,
    vrfs: &[String],
) {
    egui::Grid::new(("iface_grid", key))
        .num_columns(2)
        .spacing([4.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Namn"));
            if name_editable {
                ui.add(egui::TextEdit::singleline(&mut iface.name).desired_width(145.0));
            } else {
                ui.weak(tr("följer VM:ens/kortets namn"));
            }
            ui.end_row();

            if matches!(
        owner,
        NodeKind::Pc | NodeKind::Container | NodeKind::Router | NodeKind::Host
    ) {
                ui.label("");
                ui.checkbox(&mut iface.dhcp, tr("Hämta adress med DHCP"))
                    .on_hover_text(tr("Enheten frågar en DHCP-server efter en adress när nätet byggs. Ange då ingen egen adress"));
                ui.end_row();

                ui.label(tr("Auto-IPv6"));
                egui::ComboBox::from_id_salt(("auto6", key))
                    .selected_text(tr(iface.auto6.label()))
                    .show_ui(ui, |ui| {
                        for a in [Auto6::Off, Auto6::Slaac, Auto6::Dhcp6] {
                            ui.selectable_value(&mut iface.auto6, a, tr(a.label()));
                        }
                    })
                    .response
                    .on_hover_text(tr("SLAAC: enheten bildar sin adress av routerns annonser. DHCPv6: adressen hämtas från routern. IPv6 måste vara påslaget i enheten"));
                ui.end_row();
            }

            if owner.is_switch() {
                ui.label("");
                ui.checkbox(&mut iface.dot1x, tr("Kräv 802.1X-inloggning")).on_hover_text(
                    tr("Porten släpper ingen trafik förrän datorn loggat in. På ett bond gäller det \
                     alla kablar. Ange switchens managementadress och RADIUS-server under Switch"),
                );
                ui.end_row();
                if iface.dot1x {
                    nac_fields(ui, iface);
                }
            }
            if matches!(owner, NodeKind::Pc | NodeKind::Router) {
                ui.label(tr("MAC-adress"));
                ui.add(
                    egui::TextEdit::singleline(&mut iface.mac)
                        .desired_width(145.0)
                        .hint_text(tr("ny varje bygge")),
                )
                .on_hover_text(tr("En fast adress, t.ex. 02:00:00:00:00:30, för MAC-inloggning"));
                ui.end_row();
                ui.label("");
                let mut on = iface.eap.is_some();
                if ui.checkbox(&mut on, tr("Logga in med 802.1X")).changed() {
                    iface.eap = on.then(EapLogin::default);
                }
                ui.end_row();
                if let Some(login) = iface.eap.as_mut() {
                    ui.label(tr("Användarnamn"));
                    ui.add(egui::TextEdit::singleline(&mut login.identity).desired_width(145.0));
                    ui.end_row();
                    ui.label(tr("Lösenord"));
                    ui.add(
                        egui::TextEdit::singleline(&mut login.password)
                            .desired_width(145.0)
                            .password(true)
                            .hint_text("natlabb"),
                    );
                    ui.end_row();
                }
            }

            ui.label(tr("Adresser"));
            let id = egui::Id::unique(("addrs", key));
            ui.add_enabled_ui(!iface.dhcp, |ui| {
                if let Some(v) = buf_edit(
                    ui,
                    id,
                    &iface.addrs,
                    |a| a.join(", "),
                    |s| Some(parse_addrs(s)),
                    if iface.dhcp { tr("ges av DHCP") } else { "10.10.110.10/24, ..." },
                    145.0,
                ) {
                    iface.addrs = v;
                }
            });
            ui.end_row();

            // VRF:er finns bara på enheter med egen namnrymd.
            if !owner.is_switch() && (!vrfs.is_empty() || !iface.vrf.is_empty()) {
                ui.label(tr("VRF"));
                vrf_combo(ui, ("iface_vrf", key), &mut iface.vrf, vrfs, 145.0);
                ui.end_row();
            }

            ui.label(tr("MTU"));
            let id = egui::Id::unique(("mtu", key));
            if let Some(v) = buf_edit(
                ui,
                id,
                &iface.mtu,
                |m| m.map(|x| x.to_string()).unwrap_or_default(),
                parse_mtu,
                "standard (1500)",
                145.0,
            ) {
                iface.mtu = v;
            }
            ui.end_row();

            ui.label(tr("Text"));
            ui.add(
                egui::TextEdit::singleline(&mut iface.description)
                    .char_limit(80)
                    .desired_width(145.0)
                    .hint_text(tr("beskrivning")),
            );
            ui.end_row();

            ui.label("");
            ui.checkbox(&mut iface.up, tr("Uppe"));
            ui.end_row();

            if owner == NodeKind::Host {
                ui.label("");
                ui.checkbox(&mut iface.bridged, tr("Koppla till bryggan"));
                ui.end_row();
            }

            if owner.is_switch() {
                ui.label(tr("VLAN"));
                if owner == NodeKind::OvsSwitch {
                    vlan_mode_editor(ui, key, &mut iface.vlan);
                } else {
                    bridge_vlan_editor(ui, key, &mut iface.vlan, &mut iface.native_vlan);
                }
                ui.end_row();
                voip_section::voice_vlan_row(ui, &mut iface.voice_vlan);
                ui.end_row();
            }
        });
    if matches!(
        owner,
        NodeKind::Pc | NodeKind::Container | NodeKind::Router | NodeKind::Host
    ) {
        subif_list(ui, key, parent, &mut iface.vlans, vrfs);
    }
    if !owner.is_switch() && !owner.is_single_iface() {
        qos_ui::qos_fields(ui, key, iface);
    }
}

fn status_block(ui: &mut egui::Ui, info: &InspectorInfo<'_>, place: Option<&Placement>) {
    if !info.applied {
        return;
    }
    let Some(p) = place else { return };
    ui.add_space(4.0);
    match info.status.get(&(p.ns.clone(), p.ifname.clone())) {
        Some(s) => {
            ui.label(RichText::new(tr("Läge just nu")).italics());
            egui::Grid::new(("status_grid", &p.ns, &p.ifname))
                .num_columns(2)
                .spacing([8.0, 2.0])
                .show(ui, |ui| {
                    ui.weak(tr("Tillstånd"));
                    ui.label(&s.operstate);
                    ui.end_row();
                    ui.weak(tr("MAC"));
                    ui.label(RichText::new(&s.mac).monospace());
                    ui.end_row();
                    ui.weak(tr("MTU"));
                    ui.label(s.mtu.to_string());
                    ui.end_row();
                    ui.weak(tr("Mottaget"));
                    ui.label(trf(format!("{} paket ({} byte)", s.rx_packets, s.rx_bytes)));
                    ui.end_row();
                    ui.weak(tr("Skickat"));
                    ui.label(trf(format!("{} paket ({} byte)", s.tx_packets, s.tx_bytes)));
                    ui.end_row();
                });
        }
        None => {
            ui.weak(tr("Gränssnittet har inte lästs av än."));
        }
    }
}

/// VM-enhetens inställningar som en lista med steg.
#[allow(clippy::too_many_arguments)]
fn vm_section(
    ui: &mut egui::Ui,
    n: &mut crate::model::Node,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    start_vm: &mut bool,
    copy_qemu: &mut bool,
    copy_xml: &mut bool,
    suggest: &mut bool,
) {
    let id = n.id;
    heading(ui, tr("Virtuell maskin"));
    super::inspector_vmsys::system_choice(ui, n);
    if let Some(sys) = n.vm.system {
        super::inspector_vmsys::section(ui, n, sys, info, actions, start_vm);
        return;
    }
    let running = info.vm.running.contains(&id);
    let starting = info.vm.starting.contains(&id);

    ui.checkbox(&mut n.vm.netboot, tr("Starta från nätet"))
        .on_hover_text(tr(
            "VM:en startar över PXE från en DHCP-server med nätverksstart i samma nät. \
             Ingen avbild eller disk behövs.",
        ));

    // 1. Avbild.
    ui.label(RichText::new(tr("1. Välj avbild")).strong());
    let custom_id = ui.make_persistent_id(("vm_custom", id));
    let custom_flag: bool = ui.data(|d| d.get_temp(custom_id)).unwrap_or(false);
    let custom = n.vm.image.is_empty() && (custom_flag || !n.vm.disk.trim().is_empty());
    let cur = match vm::find_image(&n.vm.image) {
        Some(i) => tr(i.title).to_string(),
        None if custom => tr("Egen diskavbild…").to_string(),
        None => tr("Ingen (bara nätverkskort)").to_string(),
    };
    egui::ComboBox::from_id_salt(("vm_image", id))
        .width(250.0)
        .selected_text(cur)
        .show_ui(ui, |ui| {
            for img in vm::catalog() {
                let label = trf(format!("{}  (~{} MB)", img.title, img.size_mb));
                if ui
                    .selectable_label(n.vm.image == img.id, label)
                    .on_hover_text(tr(img.description))
                    .clicked()
                {
                    n.vm.image = img.id.to_string();
                    n.vm.disk.clear();
                    ui.data_mut(|d| d.insert_temp(custom_id, false));
                }
            }
            if ui
                .selectable_label(custom, tr("Egen diskavbild…"))
                .on_hover_text(tr("Peka ut en egen qcow2- eller img-fil"))
                .clicked()
            {
                n.vm.image.clear();
                ui.data_mut(|d| d.insert_temp(custom_id, true));
            }
            if ui
                .selectable_label(!custom && n.vm.image.is_empty(), tr("Ingen (bara nätverkskort)"))
                .on_hover_text(tr(
                    "Skapar bara TAP-gränssnittet, så att du kan starta en egen VM",
                ))
                .clicked()
            {
                n.vm.image.clear();
                n.vm.disk.clear();
                ui.data_mut(|d| d.insert_temp(custom_id, false));
            }
        });
    let img = vm::find_image(&n.vm.image);
    if let Some(i) = img {
        ui.weak(tr(i.description));
    }
    if custom {
        ui.add(
            egui::TextEdit::singleline(&mut n.vm.disk)
                .desired_width(f32::INFINITY)
                .hint_text(tr("/sökväg/till/disk.qcow2")),
        )
        .on_hover_text(tr("Sökvägen till en diskavbild du redan har"));
    }

    // 2. Ladda ner.
    if let Some(i) = img {
        ui.add_space(6.0);
        ui.label(RichText::new(tr("2. Ladda ner")).strong());
        if vm::is_downloaded(i) {
            ui.label(tr("Nedladdad. Avbilden finns på datorn."));
        } else if let Some((d, t)) = info.vm.downloads.get(i.id) {
            let frac = if *t > 0 { *d as f32 / *t as f32 } else { 0.0 };
            ui.add(egui::ProgressBar::new(frac).text(trf(format!(
                "{} / {} MB",
                d / 1_000_000,
                t / 1_000_000
            ))));
        } else if ui
            .button(trf(format!("Ladda ner (~{} MB)", i.size_mb)))
            .on_hover_text(tr("Hämtar avbilden en gång. Alla VM:ar av samma sort delar den."))
            .clicked()
        {
            actions.push(InspectorAction::DownloadImage(i.id.to_string()));
        }
    }

    // 3. Adress i VM:en.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("3. Adress i VM:en")).strong());
    ui.weak(tr(
        "Det här är adressen INUTI VM:en. Den sätts av cloud-init när VM:en startar. Tom = DHCP.",
    ));
    if img.is_some_and(|i| !i.cloud_init) {
        ui.colored_label(
            yellow(ui),
            tr("Den här avbilden läser inte cloud-init: ställ in adressen i VM:en själv."),
        );
    }
    ui.horizontal(|ui| {
        let key = egui::Id::unique(("vm_addrs", id));
        if let Some(v) = buf_edit(
            ui,
            key,
            &n.vm.addrs,
            |a| a.join(", "),
            |s| Some(parse_addrs(s)),
            "10.10.110.20/24",
            150.0,
        ) {
            n.vm.addrs = v;
        }
        if ui
            .button(tr("Föreslå"))
            .on_hover_text(tr("Föreslår en ledig adress i samma nät som kabeln"))
            .clicked()
        {
            *suggest = true;
        }
    });
    ui.horizontal(|ui| {
        ui.label(tr("Gateway"));
        ui.add(
            egui::TextEdit::singleline(&mut n.vm.gateway)
                .desired_width(150.0)
                .hint_text(tr("t.ex. 10.10.110.1")),
        )
        .on_hover_text(tr("Routern VM:en skickar trafik till andra nät via"));
    });

    // 4. Starta.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("4. Starta")).strong());
    if info.vm.missing_qemu {
        ui.colored_label(
            yellow(ui),
            tr("QEMU saknas på datorn, så VM:ar kan inte startas."),
        );
        if ui
            .button(tr("Installera QEMU"))
            .on_hover_text(tr("Installerar qemu-system, qemu-utils och cloud-image-utils"))
            .clicked()
        {
            actions.push(InspectorAction::InstallQemu);
        }
    }
    ui.horizontal_wrapped(|ui| {
        if running {
            ui.colored_label(Color32::from_rgb(70, 190, 100), tr("Kör"));
            if ui
                .button(tr("Stoppa"))
                .on_hover_text(tr("Stänger av VM:en direkt"))
                .clicked()
            {
                actions.push(InspectorAction::StopVm(id));
            }
        } else if starting {
            ui.spinner();
            ui.label(tr("Förbereder…"));
        } else if ui
            .add_enabled(!info.vm.missing_qemu, egui::Button::new(tr("Starta VM")))
            .on_hover_text(tr("Bygger nätet vid behov, förbereder disken och startar VM:en"))
            .clicked()
        {
            *start_vm = true;
        }
        if ui
            .add_enabled(!running, egui::Button::new(tr("Återställ disk")))
            .on_hover_text(tr("Raderar VM:ens ändringar så att den startar som ny"))
            .clicked()
        {
            actions.push(InspectorAction::ResetDisk(id));
        }
    });
    if let Some(i) = img {
        ui.weak(trf(format!("Inloggning: {}", i.login_hint)));
    }

    ui.add_space(6.0);
    egui::CollapsingHeader::new(tr("Fler inställningar"))
        .id_salt(("vm_more", id))
        .show(ui, |ui| {
            egui::Grid::new(("vm_grid", id))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Användare"));
                    ui.add(
                        egui::TextEdit::singleline(&mut n.vm.user)
                            .desired_width(150.0)
                            .hint_text("natlabb"),
                    )
                    .on_hover_text(tr("Inloggningsnamnet som cloud-init skapar"));
                    ui.end_row();
                    ui.label(tr("Lösenord"));
                    ui.add(
                        egui::TextEdit::singleline(&mut n.vm.password)
                            .desired_width(150.0)
                            .hint_text("natlabb"),
                    )
                    .on_hover_text(tr("Lösenordet som cloud-init sätter"));
                    ui.end_row();
                    ui.label(tr("Minne"));
                    let min = img.map(|i| i.min_memory_mb).unwrap_or(64).max(64);
                    ui.add(
                        egui::DragValue::new(&mut n.vm.memory_mb)
                            .range(min..=1_048_576)
                            .suffix(tr(" MB")),
                    )
                    .on_hover_text(tr("Så mycket minne får VM:en"));
                    ui.end_row();
                    ui.label(tr("Processorer"));
                    ui.add(egui::DragValue::new(&mut n.vm.cpus).range(0..=64))
                        .on_hover_text(tr("0 betyder en processor"));
                    ui.end_row();
                    ui.label(tr("MAC-adress"));
                    let ph = n.vm.mac_for(n.id);
                    ui.add(
                        egui::TextEdit::singleline(&mut n.vm.mac)
                            .desired_width(150.0)
                            .hint_text(ph),
                    )
                    .on_hover_text(tr("Tom = räknas fram från enhetens id"));
                    ui.end_row();
                    ui.label(tr("Extra QEMU-argument"));
                    ui.add(
                        egui::TextEdit::singleline(&mut n.vm.extra_args)
                            .desired_width(150.0)
                            .hint_text("-vga virtio"),
                    )
                    .on_hover_text(tr("Läggs till sist på QEMU-kommandot"));
                    ui.end_row();
                });
            ui.checkbox(&mut n.vm.graphical, tr("Visa skärm i eget fönster"))
                .on_hover_text(tr(
                    "Av: VM:ens textkonsol visas i fliken Konsol. På: QEMU öppnar ett eget fönster.",
                ));
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(tr("Kopiera QEMU-kommando"))
                    .on_hover_text(tr("För att starta VM:en själv i en terminal"))
                    .clicked()
                {
                    *copy_qemu = true;
                }
                if ui
                    .button(tr("Kopiera libvirt-XML"))
                    .on_hover_text(tr("För libvirt/virt-manager"))
                    .clicked()
                {
                    *copy_xml = true;
                }
            });
        });
}

/// Är en rutt en standardrutt? Den tillåts aldrig i Azure-VM:en.
fn is_default_route(r: &str) -> bool {
    let first = r.split_whitespace().next().unwrap_or("");
    first == "default" || first == "0.0.0.0/0"
}

fn parse_routes(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// Labbadressen och rutterna inuti en molnmaskin (steg 3), gemensamt för
/// Azure och AWS.
#[allow(clippy::too_many_arguments)]
fn cloud_address_fields(
    ui: &mut egui::Ui,
    id: NodeId,
    key: &str,
    addrs: &mut Vec<String>,
    routes: &mut Vec<String>,
    suggest: &mut bool,
    addr_width: f32,
    route_width: f32,
) {
    ui.horizontal(|ui| {
        let key = egui::Id::unique((key, "addrs", id));
        if let Some(v) = buf_edit(
            ui,
            key,
            addrs,
            |a| a.join(", "),
            |s| Some(parse_addrs(s)),
            "192.168.1.50/24",
            addr_width,
        ) {
            *addrs = v;
        }
        if ui
            .button(tr("Föreslå"))
            .on_hover_text(tr("Föreslår en ledig adress i samma nät som kabeln"))
            .clicked()
        {
            *suggest = true;
        }
    });
    let aws = key == "aws";
    ui.label(if aws {
        tr("Extra rutter i instansen")
    } else {
        tr("Extra rutter i VM:en")
    });
    let key = egui::Id::unique((key, "routes", id));
    if let Some(v) = buf_edit(
        ui,
        key,
        routes,
        |a| a.join(", "),
        |s| Some(parse_routes(s)),
        "192.168.2.0/24 via 192.168.1.1",
        route_width,
    ) {
        *routes = v;
    }
    ui.weak(if aws {
        tr("Exempel: 192.168.2.0/24 via 192.168.1.1, så att instansen når ett annat labbnät. Skilj flera med komma.")
    } else {
        tr("Exempel: 192.168.2.0/24 via 192.168.1.1, så att VM:en når ett annat labbnät. Skilj flera med komma.")
    });
}

/// Knappen som installerar WireGuard när det saknas.
fn wireguard_missing(ui: &mut egui::Ui, missing: bool, actions: &mut Vec<InspectorAction>) {
    if !missing {
        return;
    }
    ui.colored_label(
        yellow(ui),
        tr("WireGuard saknas på datorn, och tunneln behöver det."),
    );
    if ui
        .button(tr("Installera WireGuard"))
        .on_hover_text(tr(
            "Installerar wireguard-tools (och wireguard-go om kärnan saknar WireGuard)",
        ))
        .clicked()
    {
        actions.push(InspectorAction::AzureInstallWg);
    }
}

/// Snurran och de senaste lägesraderna för ett pågående jobb.
fn job_progress(ui: &mut egui::Ui, label: &str, lines: Option<&Vec<String>>) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(trl(label));
    });
    let lines = lines.map_or(&[][..], Vec::as_slice);
    for l in &lines[lines.len().saturating_sub(4)..] {
        ui.weak(trl(l));
    }
}

/// Hur den byggda tunneln mår. `hint` visas när ingen kontakt fås.
fn tunnel_health(ui: &mut egui::Ui, tunnel: Tunnel, hint: &str) {
    match tunnel {
        Tunnel::Up(s) => {
            ui.colored_label(
                Color32::from_rgb(70, 190, 100),
                trf(format!("Tunneln är uppe: senaste kontakt för {s} s sedan")),
            );
        }
        Tunnel::Unknown => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(tr("Väntar på kontakt…"));
            });
        }
        Tunnel::NoContact(s) if s < 30 => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(trf(format!("Väntar på kontakt ({s} s)…")));
            });
        }
        Tunnel::NoContact(_) => {
            ui.colored_label(red(ui), tr("Ingen kontakt än"));
            ui.weak(hint);
        }
    }
}

fn azure_section(
    ui: &mut egui::Ui,
    n: &mut crate::model::Node,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    suggest: &mut bool,
) {
    let id = n.id;
    let az = &info.az;
    let blue = Color32::from_rgb(70, 160, 235);
    let green = Color32::from_rgb(70, 190, 100);
    heading(ui, tr("Azure-VM"));
    let busy = az.busy.get(&id);

    // 1. Logga in.
    ui.label(RichText::new(tr("1. Logga in")).strong());
    if !az.installed {
        ui.colored_label(yellow(ui), tr("Kommandot az (Azure CLI) saknas på datorn."));
        if ui
            .button(tr("Installera az…"))
            .on_hover_text(tr("Öppnar Azure-fönstret, där az kan installeras"))
            .clicked()
        {
            actions.push(InspectorAction::AzureOpenWindow);
        }
    } else {
        match (az.logged_in, az.account) {
            (Some(true), Some(a)) => {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(green, tr("Inloggad"));
                    ui.label(trf(format!("som {} ({})", a.user, a.subscription_name)));
                });
            }
            (None, _) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Kontrollerar inloggningen…"));
                });
            }
            _ => {
                ui.label(tr("Inte inloggad i Azure."));
                if ui
                    .button(tr("Logga in…"))
                    .on_hover_text(tr(
                        "Öppnar Azure-fönstret med inloggning via en kod i webbläsaren",
                    ))
                    .clicked()
                {
                    actions.push(InspectorAction::AzureOpenWindow);
                }
            }
        }
    }

    // 2. Välj VM.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("2. Välj VM")).strong());
    let cur = if n.azure.chosen() {
        format!("{} ({})", n.azure.vm_name, n.azure.resource_group)
    } else {
        tr("Välj en VM…").to_string()
    };
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt(("az_vm", id))
            .width(220.0)
            .selected_text(cur)
            .show_ui(ui, |ui| {
                if az.vms.is_empty() {
                    ui.weak(if az.vms_loading {
                        tr("Hämtar listan…")
                    } else {
                        tr("Inga VM:ar hittades. Tryck på uppdatera.")
                    });
                }
                for v in az.vms {
                    let problem = v.problem();
                    let sel = n.azure.vm_name == v.name && n.azure.resource_group == v.resource_group;
                    let label = match &problem {
                        Some(p) => format!("{}  ({})", v.name, trl(p)),
                        None => format!("{}  ({}, {})", v.name, v.location, v.power_state),
                    };
                    let r = ui.add_enabled(problem.is_none() || sel, egui::Button::selectable(sel, label));
                    if r.clicked() {
                        n.azure.vm_name = v.name.clone();
                        n.azure.resource_group = v.resource_group.clone();
                        n.azure.public_ip = v.public_ip.clone();
                        if let Some(a) = az.account {
                            n.azure.subscription = a.subscription_id.clone();
                        }
                        n.azure.remote_pubkey.clear();
                    }
                }
            });
        if az.vms_loading {
            ui.spinner();
        } else if ui
            .small_button(tr("Uppdatera"))
            .on_hover_text(tr("Hämtar listan över VM:ar från Azure igen"))
            .clicked()
        {
            actions.push(InspectorAction::AzureRefreshVms);
        }
    });
    if let Some(v) = az
        .vms
        .iter()
        .find(|v| v.name == n.azure.vm_name && v.resource_group == n.azure.resource_group)
    {
        if let Some(p) = v.problem() {
            ui.colored_label(yellow(ui), trl(&p));
        } else {
            ui.weak(format!(
                "{} i {}, {}. Publik adress {}.",
                v.size, v.location, v.power_state, v.public_ip
            ));
        }
    } else if !n.azure.chosen() {
        ui.weak(tr(
            "Listan visar VM:arna i din prenumeration. Bara Linux-VM:ar med publik adress går att koppla in.",
        ));
    }

    // 3. Adress.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("3. Adress i Azure-VM:en")).strong());
    ui.weak(tr("Adressen på VM:ens nya nätkort (vx-natlabb), alltså labbnätet. VM:ens vanliga Azure-adress rörs inte."));
    cloud_address_fields(
        ui,
        id,
        "az",
        &mut n.azure.addrs,
        &mut n.azure.routes,
        suggest,
        150.0,
        230.0,
    );
    if n.azure.routes.iter().any(|r| is_default_route(r)) {
        ui.colored_label(
            red(ui),
            tr("En standardrutt (default eller 0.0.0.0/0) är inte tillåten: VM:en skulle tappa kontakten med internet och Azure."),
        );
    }

    // 4. Anslut.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("4. Anslut")).strong());
    let connected = n.azure.connected();
    let ready = n.azure.chosen() && az.logged_in == Some(true);
    wireguard_missing(ui, az.missing_wg, actions);
    if let Some(label) = busy {
        job_progress(ui, label, az.progress.get(&id));
    } else if connected {
        match az.tunnel.get(&id).copied().unwrap_or(Tunnel::Unknown) {
            _ if !info.applied => {
                ui.colored_label(yellow(ui), tr("Ansluten i Azure, men nätet är inte byggt."));
                if az.manual {
                    ui.weak(tr("Tryck på Bygg (F5) för att bygga tunneln."));
                }
            }
            t => tunnel_health(
                ui,
                t,
                tr(
                    "Kontrollera att VM:en är igång, att UDP-porten är öppen i Azure (nätverkssäkerhetsgruppen) och att datorn når internet.",
                ),
            ),
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(tr("Koppla från"))
                .on_hover_text(tr("Tar bort tunneln i Azure-VM:en och här"))
                .clicked()
            {
                actions.push(InspectorAction::AzureDisconnect(id));
            }
        });
    } else {
        let tip = if !n.azure.chosen() {
            tr("Välj en VM först")
        } else if az.logged_in != Some(true) {
            tr("Logga in först")
        } else {
            tr("Förbereder Azure-VM:en och bygger tunneln. Tar någon minut")
        };
        if ui
            .add_enabled(ready && !az.missing_wg, egui::Button::new(tr("Anslut")))
            .on_hover_text(tip)
            .clicked()
        {
            actions.push(InspectorAction::AzureConnect(id));
        }
        if !ready {
            ui.weak(tip);
        }
    }

    // VM i Azure.
    if n.azure.chosen() {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            let running = az.vms.iter().find(|v| v.name == n.azure.vm_name && v.resource_group == n.azure.resource_group).map(|v| v.running());
            if running != Some(true)
                && ui
                    .add_enabled(busy.is_none() && az.logged_in == Some(true), egui::Button::new(tr("Starta VM i Azure")))
                    .on_hover_text(tr("az vm start. Tar någon minut"))
                    .clicked()
            {
                actions.push(InspectorAction::AzureStartVm(id));
            }
            if running != Some(false)
                && ui
                    .add_enabled(busy.is_none() && az.logged_in == Some(true), egui::Button::new(tr("Stoppa")))
                    .on_hover_text(tr("Stänger av och avallokerar VM:en, så att den inte kostar pengar"))
                    .clicked()
            {
                actions.push(InspectorAction::AzureStopVm(id));
            }
            if ui.button(tr("Öppna i Azure-portalen")).clicked() {
                actions.push(InspectorAction::OpenUrl(format!(
                    "https://portal.azure.com/#@/resource/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Compute/virtualMachines/{}/overview",
                    n.azure.subscription, n.azure.resource_group, n.azure.vm_name
                )));
            }
        });
    }
    let _ = (blue, azure::DEFAULT_PORT);
}

#[path = "inspector_aws.rs"]
mod aws_section;

#[cfg(test)]
mod tests {
    use super::*;

    /// Allt som ritas, som text. Ytan är hög så att inget hamnar utanför.
    pub(super) fn drawn(add: &mut dyn FnMut(&mut egui::Ui)) -> String {
        let ctx = egui::Context::default();
        let size = egui::vec2(320.0, 20_000.0);
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let mut texts = String::new();
        // Första varvet mäter, det andra ritar med rätt mått.
        for _ in 0..2 {
            let mut out = ctx.run_ui(input(), |ui| add(ui));
            out.textures_delta.clear();
            texts = format!("{:?}", out.shapes);
        }
        texts
    }

    /// egui skriver en varning i ritningen när två fält delar id. Då öppnas till
    /// exempel alla rullistor samtidigt.
    #[test]
    fn falten_i_alla_mallar_har_eget_id() {
        let (stp, reads) = (Default::default(), Default::default());
        let (downloads, running, starting) = (Default::default(), Default::default(), Default::default());
        let (busy, progress, tunnel) = (Default::default(), Default::default(), Default::default());
        for tpl in crate::templates::all() {
            let mut topo = (tpl.build)();
            // Multicastfälten som upprepas: flera fasta grupper och PIM per gränssnitt.
            for n in &mut topo.nodes {
                if let Some(m) = &mut n.switch.multicast {
                    m.groups = vec![Default::default(), Default::default()];
                }
                if let Some(p) = &mut n.ns.routing.pim {
                    p.ifaces = ["eth0", "eth1"]
                        .map(|i| crate::pim::PimIface {
                            iface: i.into(),
                            igmp: true,
                        })
                        .to_vec();
                }
            }
            let nodes: Vec<_> = topo.nodes.iter().map(|n| Selection::Node(n.id)).collect();
            let links: Vec<_> = topo.links.iter().map(|l| Selection::Link(l.id)).collect();
            for selection in nodes.into_iter().chain(links) {
                let info = InspectorInfo {
                    ssh_ports: &Default::default(),
                    rest_ports: &Default::default(),
                    gnmi_ports: &Default::default(),
                    guest: false,
                    applied: false,
                    status: &Default::default(),
                    stp: &stp,
                    problems: &[],
                    vm: VmUi {
                        downloads: &downloads,
                        running: &running,
                        starting: &starting,
                        live: &Default::default(),
                        missing_qemu: false,
                    },
                    aws: AwsUi {
                        installed: true,
                        logged_in: Some(true),
                        identity: None,
                        profile: "",
                        region: "",
                        instances: &[],
                        loading: false,
                    },
                    az: AzureUi {
                        installed: true,
                        logged_in: Some(true),
                        account: None,
                        vms: &[],
                        vms_loading: false,
                        busy: &busy,
                        progress: &progress,
                        tunnel: &tunnel,
                        missing_wg: false,
                        manual: true,
                    },
                    reads: &reads,
                    k8s: &Default::default(),
                    data_lab: "lab",
                };
                let texts = drawn(&mut |ui| {
                    show(ui, &mut topo, selection, &info);
                });
                assert!(texts.contains("Galley"), "{}: {selection:?} ritades inte", tpl.id);
                assert!(!texts.contains("use of widget ID"), "{}: {selection:?}", tpl.id);
            }
        }
    }
}
