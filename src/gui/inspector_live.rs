//! Avläsning och DHCP i egenskapspanelen: routingtabell, ARP-tabell, MAC-adresstabell,
//! DHCP-servrar, relä, lån och logg.
//!
//! Panelen läser inget själv. Den ber appen läsa (`InspectorAction::Read`) så länge en
//! sektion är öppen, och visar det som kommit tillbaka (`InspectorInfo::reads`).

use crate::i18n::{tr, trf, trl};
use std::net::Ipv4Addr;

use super::*;
use crate::balance;
use crate::dhcp;
use crate::dns;
use crate::firewall;
use crate::gui::tables::{MacTable, NeighTable, RouteTable};
use crate::inspect;
use crate::model::{
    Account, Appliance, Backend, BalanceAlgorithm, DhcpRelay, DhcpServer, DnsRecord, DnsRecordKind,
    FirewallAction, FirewallProto, FirewallRule, FirewallZone, IpsecAuth, IpsecCert, LdapGroup, Node,
    PortSecurity, PortSecurityAction, Service, ServiceEngine, ServiceKind, Share, VpnMode, Zone,
    mac_normalized,
};
use crate::nat;
use crate::portsecurity;
use crate::services;

#[path = "inspector_mon.rs"]
mod mon;
pub(super) use mon::client_section;

/// Utdata från en avläsning.
#[derive(Clone, Debug, Default)]
pub struct ReadOut {
    pub text: String,
    pub error: Option<String>,
    /// Hur länge sedan den lästes.
    pub age_secs: u64,
}

fn want(actions: &mut Vec<InspectorAction>, key: String, argv: Vec<String>, every_ms: u64) {
    actions.push(InspectorAction::Read { key, argv, every_ms });
}

/// Köerna på kabelns ändar just nu (`tc qdisc show`), i ett byggt nät.
pub(super) fn netem_status(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: LinkId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(l) = topo.link(id) else { return };
    if !info.applied || l.netem_active().is_none() {
        return;
    }
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Läge just nu")).italics());
    let queued = |p: &crate::model::Placement| {
        [(&l.a, &l.b), (&l.b, &l.a)]
            .iter()
            .any(|(ep, peer)| ep.iface.qos.is_some() && topo.placement(ep, peer).as_ref() == Some(p))
    };
    // Gränssnitt med QoS har sina räknare under gränssnittet.
    for p in crate::plan::netem_ends(topo, l)
        .into_iter()
        .filter(|p| !queued(p))
    {
        let ns = p.ns.as_deref();
        let key = format!("netem:{}:{}", ns.unwrap_or(""), p.ifname);
        want(
            actions,
            key.clone(),
            crate::netem::show_argv(ns, &p.ifname),
            3_000,
        );
        let text = match info.reads.get(&key) {
            None => tr("läser ...").to_string(),
            Some(o) if o.error.is_some() => tr("gick inte att läsa").to_string(),
            Some(o) => crate::netem::parse_show(&o.text).unwrap_or_else(|| tr("ingen netem-kö").into()),
        };
        ui.weak(format!("{} {}: {text}", ns.unwrap_or(tr("datorn")), p.ifname));
    }
}

/// Bondets kablar och vilka som bär trafik just nu, i ett byggt nät.
pub(super) fn bond_status(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: LinkId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(g) = crate::bond::group_of(topo, id) else {
        return;
    };
    if !info.applied {
        return;
    }
    ui.label(RichText::new(tr("Bondet just nu")).italics());
    let mut ports = g.second.is_some() && g.mode == crate::bond::BondMode::ActiveBackup;
    for part in crate::bond::parts(topo, &g) {
        let node = part.node;
        // En switch mot två med en enda kabel i Open vSwitch har inget bond,
        // bara en port med LACP.
        if g.second.is_some() && part.links.len() == 1 && crate::bond::is_ovs(topo, node) {
            ports = true;
            continue;
        }
        let Some(n) = topo.node(node) else { continue };
        let name = crate::bond::iface_name(topo, node, part.primary());
        let ovs = crate::bond::is_ovs(topo, node);
        let argv = if ovs {
            crate::bond::ovs_show_argv(&name)
        } else {
            crate::bond::links_argv(n.netns())
        };
        let key = format!("bond:{}", argv.join(" "));
        want(actions, key.clone(), argv, 2_000);
        let text = match info.reads.get(&key) {
            None => tr("läser ...").to_string(),
            Some(o) if o.error.is_some() => tr("gick inte att läsa").to_string(),
            Some(o) => {
                let members = if ovs {
                    crate::bond::parse_ovs(&o.text)
                } else {
                    crate::bond::parse_links(&o.text, &name)
                };
                if members.is_empty() {
                    tr("bondet finns inte").to_string()
                } else {
                    members
                        .iter()
                        .map(|m| {
                            format!(
                                "{} {}",
                                m.name,
                                if m.active { tr("aktiv") } else { tr("inte aktiv") }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            }
        };
        ui.weak(format!("{} {name}: {text}", n.name));
    }
    if ports {
        dual_ports(ui, topo, &g, info, actions);
    }
}

/// Mot två switchar: switcharnas portar mot enheten och deras länk.
fn dual_ports(
    ui: &mut egui::Ui,
    topo: &Topology,
    g: &crate::bond::Group,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let argv = crate::bond::links_argv(None);
    let key = format!("bond:{}", argv.join(" "));
    want(actions, key.clone(), argv, 2_000);
    for switch in [Some(g.b), g.second].into_iter().flatten() {
        let Some(n) = topo.node(switch) else { continue };
        let names: Vec<String> = crate::bond::links_to(topo, g, switch)
            .iter()
            .filter_map(|id| {
                let (me, peer) = topo.link(*id)?.ends_for(switch)?;
                topo.placement(me, peer).map(|p| p.ifname)
            })
            .collect();
        let text = match info.reads.get(&key) {
            None => tr("läser ...").to_string(),
            Some(o) if o.error.is_some() => tr("gick inte att läsa").to_string(),
            Some(o) => crate::bond::parse_ports(&o.text, &names)
                .iter()
                .map(|(p, up)| format!("{p} {}", if *up { tr("har länk") } else { tr("ingen länk") }))
                .collect::<Vec<_>>()
                .join(", "),
        };
        ui.weak(format!("{}: {text}", n.name));
    }
}

/// IPv4-adress med prefix → (adress, prefix).
fn parse_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, p) = s.split_once('/')?;
    let ip: Ipv4Addr = a.trim().parse().ok()?;
    let p: u8 = p.trim().parse().ok().filter(|p| *p <= 32)?;
    Some((ip, p))
}

fn net_of(ip: Ipv4Addr, p: u8) -> (u32, u32) {
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
    let net = u32::from(ip) & mask;
    (net, net | !mask)
}

/// Gränssnitt med adresser på en nod: (namn i kärnan, adresser), inklusive VLAN-subgränssnitt.
pub(super) fn l3_ifaces(topo: &Topology, id: NodeId) -> Vec<(String, Vec<String>)> {
    let topo = crate::bond::logical(topo);
    let mut v: Vec<(String, Vec<String>)> = Vec::new();
    for l in topo.links_of(id) {
        let Some((own, peer)) = l.ends_for(id) else {
            continue;
        };
        let Some(p) = topo.placement(own, peer) else {
            continue;
        };
        if v.iter().any(|(n, _)| *n == p.ifname) {
            continue;
        }
        v.push((p.ifname.clone(), own.iface.addrs.clone()));
        for s in &own.iface.vlans {
            v.push((s.name(&p.ifname), s.addrs.clone()));
        }
    }
    v
}

fn table(
    ui: &mut egui::Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    heads: &[&str],
    rows: Vec<Vec<RichText>>,
) {
    egui::Grid::new(salt)
        .striped(true)
        .spacing([10.0, 2.0])
        .show(ui, |ui| {
            for h in heads {
                ui.label(RichText::new(*h).weak().small());
            }
            ui.end_row();
            for r in rows {
                for c in r {
                    ui.label(c);
                }
                ui.end_row();
            }
        });
}

fn mono(s: impl Into<String>) -> RichText {
    RichText::new(s.into()).monospace()
}

/// En tabell från `tables.rs` med sin avläsning. Ligger i egui:s minne per nod, så
/// filter och "flyttad"-markeringar finns kvar medan panelen ritas om.
#[derive(Clone, Default)]
struct Tab<T> {
    table: T,
    /// Löpnummer på avläsningen; ett nytt nummer ger en ny avläsning.
    generation: u32,
    /// Vilket löpnummer som matats in i tabellen.
    fed: Option<u32>,
}

/// Ritar en tabell och sköter avläsningen: en avläsning när sektionen öppnas, och sedan
/// när tabellen ber om det (Uppdatera eller automatiskt).
#[allow(clippy::too_many_arguments)]
fn live_table<T: Clone + Default + Send + Sync + 'static, E>(
    ui: &mut egui::Ui,
    id: NodeId,
    what: &str,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    argv: impl Fn() -> Vec<String>,
    parse: impl Fn(&str) -> anyhow::Result<Vec<E>>,
    set: impl Fn(&mut T, Vec<E>),
    show: impl Fn(&mut T, &mut egui::Ui, bool) -> bool,
) {
    let tid = ui.make_persistent_id((what, id));
    let mut tab: Tab<T> = ui.data_mut(|d| d.remove_temp(tid)).unwrap_or_default();
    let key = format!("{what}:{id:?}:{}", tab.generation);
    if info.applied {
        // En enda avläsning per nyckel (en timme mellan omläsningar); `Uppdatera` byter nyckel.
        want(actions, key.clone(), argv(), 3_600_000);
        if tab.fed != Some(tab.generation)
            && let Some(o) = info.reads.get(&key)
        {
            if let Some(e) = &o.error {
                ui.colored_label(red(ui), trf(format!("Det gick inte att läsa av: {e}")));
                tab.fed = Some(tab.generation);
            } else {
                match parse(&o.text) {
                    Ok(rows) => set(&mut tab.table, rows),
                    Err(e) => {
                        ui.colored_label(red(ui), format!("{e:#}"));
                    }
                }
                tab.fed = Some(tab.generation);
            }
        }
    }
    ui.push_id(tid, |ui| {
        if show(&mut tab.table, ui, info.applied) {
            tab.generation += 1;
        }
    });
    ui.data_mut(|d| d.insert_temp(tid, tab));
}

/// Routingtabell och ARP-tabell för en nod med namnrymd.
pub(super) fn tables_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    // Ett nätverkssystem har egna tabeller, avlästa genom konsolen.
    if n.system().is_some() {
        return;
    }
    if !(n.kind.has_netns() || n.kind == NodeKind::Vm || n.kind.is_cloud()) {
        return;
    }
    let ns = topo.node_ns(id);
    egui::CollapsingHeader::new(RichText::new(tr("Routingtabell")).strong())
        .id_salt(("rt", id))
        .show(ui, |ui| {
            if !info.applied {
                let tid = ui.make_persistent_id(("routes_model", id));
                let mut t: RouteTable = ui.data_mut(|d| d.remove_temp(tid)).unwrap_or_default();
                t.set_data(crate::pathtrace::model_routes(topo, id));
                ui.push_id(tid, |ui| t.ui_model(ui));
                ui.data_mut(|d| d.insert_temp(tid, t));
                ui.weak(tr(
                    "Enligt ritningen. Bygg nätet för att se den riktiga tabellen.",
                ));
                return;
            }
            live_table::<RouteTable, _>(
                ui,
                id,
                "routes",
                info,
                actions,
                || inspect::routes_argv(ns.as_deref()),
                inspect::parse_routes,
                |t, mut r| {
                    crate::vrf::label_routes(topo.node(id), &mut r);
                    t.set_data(r)
                },
                |t, ui, built| t.ui(ui, built).refresh,
            );
            ui.weak(tr("Så ser tabellen ut i datorn just nu."));
        });
    egui::CollapsingHeader::new(RichText::new(tr("ARP-tabell")).strong())
        .id_salt(("arp", id))
        .show(ui, |ui| {
            live_table::<NeighTable, _>(
                ui,
                id,
                "neigh",
                info,
                actions,
                || inspect::neigh_argv(ns.as_deref()),
                inspect::parse_neigh,
                |t, r| t.set_data(r),
                |t, ui, built| t.ui(ui, built).refresh,
            );
            ui.weak(tr(
                "ARP kopplar en IP-adress till en MAC-adress. Så vet enheten vem den ska skicka till.",
            ));
        });
}

/// NAT-tabellen och de aktiva förbindelserna i en Linux-router.
pub(super) fn nat_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if n.kind != NodeKind::Router || n.ns.nat_iface.trim().is_empty() {
        return;
    }
    let Some(ns) = n.netns() else { return };
    egui::CollapsingHeader::new(RichText::new(tr("NAT-tabell")).strong())
        .id_salt(("nat_live", id))
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se NAT-reglerna och förbindelserna."));
                return;
            }
            ui.weak(tr(
                "Tabellen natlabb i routerns namnrymd och förbindelserna genom den. Den \
                 privata adressen ligger bakom routern och den maskerade är den andra sidan ser.",
            ));

            // IPv6 har en egen tabell och en egen lista över förbindelser.
            let v6 = topo.ipv6_on(id) && !nat::script6(n).is_empty();
            family(ui, id, info, actions, ns, false, v6);
            if v6 {
                family(ui, id, info, actions, ns, true, true);
            }
            ui.weak(tr(
                "Förbindelserna läses med conntrack. En tom maskerad adress betyder att \
                 förbindelsen inte är NAT:ad (än).",
            ));
        });
}

/// NAT-reglerna och förbindelserna för IPv4 eller IPv6.
fn family(
    ui: &mut egui::Ui,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    ns: &str,
    v6: bool,
    split: bool,
) {
    let (tag, label) = if v6 { ("6", tr(" (IPv6)")) } else { ("", "") };
    // Reglerna, per kedja.
    ui.add_space(4.0);
    ui.label(RichText::new(trf(format!("Regler per kedja{label}"))).strong());
    let key = format!("nat-rules{tag}:{id:?}");
    let argv = if v6 {
        nat::rules6_argv(ns)
    } else {
        nat::rules_argv(ns)
    };
    want(actions, key.clone(), argv, 2_000);
    match info.reads.get(&key) {
        Some(o) => match &o.error {
            Some(e) => {
                ui.colored_label(red(ui), trf(format!("Det gick inte att läsa av: {e}")));
            }
            None => {
                let chains = nat::parse_table(&o.text);
                if chains.is_empty() {
                    ui.weak(tr("Tabellen natlabb finns inte."));
                } else {
                    egui::Grid::new(("nat_rules", id, v6))
                        .striped(true)
                        .spacing([10.0, 2.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new(tr("Kedja")).weak().small());
                            ui.label(RichText::new(tr("Regler")).weak().small());
                            ui.end_row();
                            for c in &chains {
                                ui.vertical(|ui| {
                                    ui.label(mono(&c.name));
                                    if !c.kind.is_empty() {
                                        ui.label(RichText::new(&c.kind).weak().small());
                                    }
                                });
                                ui.vertical(|ui| {
                                    if c.rules.is_empty() {
                                        ui.weak(tr("Inga regler."));
                                    } else {
                                        for r in &c.rules {
                                            ui.label(mono(r));
                                        }
                                    }
                                });
                                ui.end_row();
                            }
                        });
                }
            }
        },
        None => {
            ui.spinner();
        }
    }

    // Förbindelserna.
    ui.add_space(6.0);
    ui.label(RichText::new(trf(format!("Aktiva förbindelser{label}"))).strong());
    let key = format!("nat-conn{tag}:{id:?}");
    let argv = if v6 {
        nat::conntrack6_argv(ns)
    } else {
        nat::conntrack_argv(ns)
    };
    want(actions, key.clone(), argv, 2_000);
    match info.reads.get(&key) {
        Some(o) => match &o.error {
            Some(e) => {
                ui.colored_label(red(ui), trf(format!("Det gick inte att läsa av: {e}")));
            }
            None => {
                let mut conns = nat::parse_conntrack(&o.text);
                // Har IPv6 en egen lista tas IPv6 inte med i den första.
                conns.retain(|c| !split || c.is_v6() == v6);
                if conns.is_empty() {
                    ui.weak(tr("Inga aktiva förbindelser."));
                } else {
                    let rows = conns
                        .iter()
                        .map(|c| {
                            vec![
                                mono(&c.proto),
                                mono(&c.state),
                                mono(&c.original),
                                mono(&c.private),
                                mono(&c.masked),
                            ]
                        })
                        .collect();
                    table(
                        ui,
                        ("nat_conn", id, v6),
                        &[
                            tr("Protokoll"),
                            tr("Tillstånd"),
                            tr("Förbindelse"),
                            tr("Privat adress"),
                            tr("Maskerad adress"),
                        ],
                        rows,
                    );
                }
            }
        },
        None => {
            ui.spinner();
        }
    }
}

/// Brandväggens zoner och regler.
pub(super) fn firewall_section(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    if n.ns.firewall_zones.is_empty() && n.ns.firewall_rules.is_empty() && n.appliance != Appliance::Brandvagg
    {
        return;
    }
    heading(ui, tr("Brandvägg (zoner och regler)"));
    ui.weak(tr(
        "Zonerna delar in gränssnitten. Trafik inifrån en zon som ingen regel matchar får zonens \
         standardpolicy. Reglerna gäller i ordning, och den första som matchar avgör.",
    ));

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Zoner")).strong());
    let mut zdel = None;
    egui::Grid::new(("fw_zones", id))
        .num_columns(4)
        .spacing([6.0, 4.0])
        .show(ui, |ui| {
            ui.weak(tr("Namn"));
            ui.weak(tr("Gränssnitt"));
            ui.weak(tr("Standardpolicy"));
            ui.end_row();
            for (i, z) in n.ns.firewall_zones.iter_mut().enumerate() {
                ui.add(
                    egui::TextEdit::singleline(&mut z.name)
                        .desired_width(76.0)
                        .hint_text("inside"),
                );
                ui.vertical(|ui| {
                    let mut del = None;
                    for (j, iface) in z.ifaces.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(iface)
                                    .desired_width(54.0)
                                    .hint_text("eth0"),
                            );
                            if ui
                                .small_button("×")
                                .on_hover_text(tr("Ta bort gränssnittet"))
                                .clicked()
                            {
                                del = Some(j);
                            }
                        });
                    }
                    if let Some(j) = del {
                        z.ifaces.remove(j);
                    }
                    if ui.small_button(tr("+ gränssnitt")).clicked() {
                        z.ifaces.push(String::new());
                    }
                });
                egui::ComboBox::from_id_salt(("fw_policy", id, i))
                    .width(68.0)
                    .selected_text(tr(z.policy.label()))
                    .show_ui(ui, |ui| {
                        for a in FirewallAction::ALL {
                            ui.selectable_value(&mut z.policy, a, tr(a.label()));
                        }
                    });
                if ui.small_button("×").on_hover_text(tr("Ta bort zonen")).clicked() {
                    zdel = Some(i);
                }
                ui.end_row();
            }
        });
    if let Some(i) = zdel {
        n.ns.firewall_zones.remove(i);
    }
    if ui.button(tr("+ Lägg till zon")).clicked() {
        n.ns.firewall_zones.push(FirewallZone::default());
    }

    ui.add_space(6.0);
    ui.label(RichText::new(tr("Regler")).strong());
    ui.weak(tr(
        "Tomma fält matchar allt. En port gäller bara TCP och UDP, och 0 betyder alla portar.",
    ));
    let mut rdel = None;
    for (i, r) in n.ns.firewall_rules.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(trf(format!("Regel {}", i + 1))).strong());
                if ui.small_button("×").on_hover_text(tr("Ta bort regeln")).clicked() {
                    rdel = Some(i);
                }
            });
            egui::Grid::new(("fw_rule", id, i))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("In"));
                    ui.add(
                        egui::TextEdit::singleline(&mut r.in_zone)
                            .desired_width(165.0)
                            .hint_text(tr("zon eller gränssnitt, tomt = alla")),
                    );
                    ui.end_row();
                    ui.label(tr("Ut"));
                    ui.add(
                        egui::TextEdit::singleline(&mut r.out_zone)
                            .desired_width(165.0)
                            .hint_text(tr("zon eller gränssnitt, tomt = alla")),
                    );
                    ui.end_row();
                    ui.label(tr("Källa"));
                    ui.add(
                        egui::TextEdit::singleline(&mut r.source)
                            .desired_width(165.0)
                            .hint_text(tr("10.0.0.0/24, tomt = alla")),
                    );
                    ui.end_row();
                    ui.label(tr("Mål"));
                    ui.add(
                        egui::TextEdit::singleline(&mut r.destination)
                            .desired_width(165.0)
                            .hint_text(tr("10.1.0.10, tomt = alla")),
                    );
                    ui.end_row();
                    ui.label(tr("Protokoll"));
                    egui::ComboBox::from_id_salt(("fw_proto", id, i))
                        .width(70.0)
                        .selected_text(tr(r.proto.label()))
                        .show_ui(ui, |ui| {
                            for p in FirewallProto::ALL {
                                ui.selectable_value(&mut r.proto, p, tr(p.label()));
                            }
                        });
                    ui.end_row();
                    ui.label(tr("Port"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut r.port).range(0..=65535));
                        if r.port == 0 {
                            ui.weak(tr("(alla)"));
                        } else if !r.proto.has_ports() {
                            ui.weak(tr("(bara TCP och UDP)"));
                        }
                    });
                    ui.end_row();
                    ui.label(tr("Åtgärd"));
                    egui::ComboBox::from_id_salt(("fw_action", id, i))
                        .width(70.0)
                        .selected_text(tr(r.action.label()))
                        .show_ui(ui, |ui| {
                            for a in FirewallAction::ALL {
                                ui.selectable_value(&mut r.action, a, tr(a.label()));
                            }
                        });
                    ui.end_row();
                    ui.label(tr("Logga"));
                    ui.checkbox(&mut r.log, tr("Skriv paketen till kärnloggen"));
                    ui.end_row();
                });
        });
    }
    if let Some(i) = rdel {
        n.ns.firewall_rules.remove(i);
    }
    if ui.button(tr("+ Lägg till regel")).clicked() {
        n.ns.firewall_rules.push(FirewallRule::default());
    }
}

/// Brandväggens räknare per regel och de senaste loggade paketen.
pub(super) fn firewall_live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if n.ns.firewall_zones.is_empty() && n.ns.firewall_rules.is_empty() {
        return;
    }
    let Some(ns) = n.netns() else { return };
    egui::CollapsingHeader::new(RichText::new(tr("Brandväggens regler")).strong())
        .id_salt(("fw_live", id))
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se räknarna och de loggade paketen."));
                return;
            }
            ui.weak(tr(
                "Tabellen natlabb_fw i routerns namnrymd. Räknaren visar hur många paket varje \
                 regel har matchat.",
            ));

            ui.add_space(4.0);
            ui.label(RichText::new(tr("Räknare per regel")).strong());
            let key = format!("fw-count:{id:?}");
            want(actions, key.clone(), firewall::counters_argv(ns), 2_000);
            match info.reads.get(&key) {
                Some(o) => match &o.error {
                    Some(e) => {
                        ui.colored_label(red(ui), trf(format!("Det gick inte att läsa av: {e}")));
                    }
                    None => {
                        let counters = firewall::parse_counters(&o.text);
                        if counters.is_empty() {
                            ui.weak(tr("Tabellen natlabb_fw finns inte."));
                        } else {
                            let rows = counters
                                .iter()
                                .map(|c| {
                                    let what =
                                        c.nr.checked_sub(1)
                                            .and_then(|i| n.ns.firewall_rules.get(i))
                                            .map(|r| trl(&firewall::describe(r, c.nr)).into_owned())
                                            .unwrap_or_else(|| trf(format!("Regel {}", c.nr)));
                                    vec![
                                        RichText::new(what),
                                        mono(c.packets.to_string()),
                                        mono(c.bytes.to_string()),
                                    ]
                                })
                                .collect();
                            table(
                                ui,
                                ("fw_count", id),
                                &[tr("Regel"), tr("Paket"), tr("Byte")],
                                rows,
                            );
                        }
                    }
                },
                None => {
                    ui.spinner();
                }
            }

            ui.add_space(6.0);
            ui.label(RichText::new(tr("Senaste loggade paketen")).strong());
            let key = format!("fw-log:{id:?}");
            want(actions, key.clone(), firewall::log_argv(ns), 5_000);
            match info.reads.get(&key) {
                Some(o) => match &o.error {
                    Some(e) => {
                        ui.colored_label(red(ui), trf(format!("Det gick inte att läsa av: {e}")));
                    }
                    None => {
                        let logs = firewall::parse_log(&o.text);
                        if logs.is_empty() {
                            ui.weak(tr("Inga loggade paket."));
                            ui.weak(tr("Kärnan skriver bara brandväggsloggar från en namnrymd när \
                                 net.netfilter.nf_log_all_netns är 1 på datorn \
                                 (sudo sysctl -w net.netfilter.nf_log_all_netns=1)."));
                        } else {
                            let start = logs.len().saturating_sub(8);
                            egui::ScrollArea::vertical()
                                .id_salt(("fw_log", id))
                                .max_height(150.0)
                                .show(ui, |ui| {
                                    for l in &logs[start..] {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(&l.time).weak().small().monospace());
                                            ui.label(mono(&l.text));
                                        });
                                    }
                                });
                        }
                    }
                },
                None => {
                    ui.spinner();
                }
            }
            ui.weak(tr("Loggade paket skrivs bara för regler med Logga ikryssad."));
        });
}

/// Rotbrygga och porttillstånd för en switch med spanning tree.
pub(super) fn stp_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if !info.applied || !n.kind.is_switch() || !n.switch.stp {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("Spanning tree just nu")).strong())
        .id_salt(("stp", id))
        .default_open(true)
        .show(ui, |ui| {
            let Some(b) = info.stp.get(&n.name) else {
                ui.weak(tr("Inte avläst än."));
                return;
            };
            if b.is_root {
                ui.label(tr("Den här switchen är rot."));
            } else {
                ui.label(trf(format!("Rotbrygga: {}", b.root)));
            }
            egui::Grid::new(("stp_ports", id))
                .num_columns(2)
                .striped(true)
                .show(ui, |ui| {
                    for p in &b.ports {
                        ui.monospace(&p.name);
                        if crate::stp::is_blocked(&p.state) {
                            ui.colored_label(red(ui), trl(p.label()));
                        } else {
                            ui.label(trl(p.label()).into_owned());
                        }
                        ui.end_row();
                    }
                });
            if n.switch.mstp.is_some() {
                mst_instances(ui, id, info, actions);
            }
        });
}

/// MSTP: roll och läge per port och instans (CIST står ovanför).
fn mst_instances(
    ui: &mut egui::Ui,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let key = format!("mst:{id:?}");
    want(actions, key.clone(), crate::rstpd::show_argv(id), 2_000);
    let Some(o) = info.reads.get(&key) else {
        ui.weak(tr("Instanserna är inte avlästa än."));
        return;
    };
    for i in crate::rstpd::parse_instances(&o.text) {
        ui.label(if i.is_root {
            trf(format!("Instans {}: den här switchen är rot.", i.id))
        } else {
            trf(format!("Instans {}: rot {}", i.id, i.root))
        });
        egui::Grid::new(("mst_ports", id, i.id))
            .num_columns(3)
            .striped(true)
            .show(ui, |ui| {
                for (port, role, state) in &i.ports {
                    ui.monospace(port);
                    ui.label(role);
                    if state == "forwarding" {
                        ui.label(state);
                    } else {
                        ui.colored_label(red(ui), state);
                    }
                    ui.end_row();
                }
            });
    }
}

/// Grannarna enligt LLDP, och hur de stämmer med ritningen.
pub(super) fn lldp_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if !info.applied || !crate::lldp::applies(n) {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("LLDP-grannar")).strong())
        .id_salt(("lldp", id))
        .default_open(true)
        .show(ui, |ui| {
            let key = format!("lldp:{id:?}");
            want(actions, key.clone(), crate::lldp::show_argv(id), 5_000);
            let Some(o) = info.reads.get(&key) else {
                ui.weak(tr("Inte avläst än."));
                return;
            };
            let seen = crate::lldp::parse_neighbors(&o.text);
            let (Some(seen), None) = (seen, &o.error) else {
                ui.colored_label(red(ui), tr("Det gick inte att läsa av lldpd."));
                return;
            };
            egui::Grid::new(("lldp_ports", id))
                .num_columns(3)
                .striped(true)
                .show(ui, |ui| {
                    for s in &seen {
                        ui.monospace(&s.local);
                        ui.label(&s.name);
                        ui.monospace(&s.port);
                        ui.end_row();
                    }
                });
            let diff = crate::lldp::compare(topo, id, &seen, &crate::lldp::host_name());
            if diff.is_empty() {
                ui.label(tr("Stämmer med ritningen."));
            }
            for d in diff {
                ui.colored_label(red(ui), trl(&d.text()));
            }
        });
}

/// Switchens MAC-adresstabell.
pub(super) fn mac_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if !n.kind.is_switch() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("MAC-adresstabell")).strong())
        .id_salt(("fdb", id))
        .default_open(info.applied)
        .show(ui, |ui| {
            live_table::<MacTable, _>(
                ui,
                id,
                "fdb",
                info,
                actions,
                || inspect::fdb_argv(n),
                |text| inspect::parse_fdb(n, text),
                |t, r| t.set_data(r),
                |t, ui, built| t.ui(ui, built).refresh,
            );
            ui.weak(tr(
                "Switchen skickar bara ramar vidare till porten där MAC-adressen sågs senast.",
            ));
        });
}

/// Port security på en switchport: inställningarna, de inlärda adresserna,
/// överträdelserna, portens läge och knappen "Återställ port".
#[allow(clippy::too_many_arguments)]
pub(super) fn port_security_section(
    ui: &mut egui::Ui,
    iface: &mut Iface,
    kind: NodeKind,
    id: NodeId,
    br: &str,
    ifname: &str,
    index: Option<usize>,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    heading(ui, tr("Port security"));
    let mut on = iface.port_security.is_some();
    if ui
        .checkbox(&mut on, tr("Port security på porten"))
        .on_hover_text(tr(
            "Porten får bara använda de tillåtna och de inlärda MAC-adresserna, högst det högsta antalet.",
        ))
        .changed()
    {
        iface.port_security = on.then(PortSecurity::default);
    }
    let Some(ps) = iface.port_security.as_mut() else {
        ui.weak(tr("Porten lär sig alla MAC-adresser som vanligt."));
        return;
    };

    egui::Grid::new(("ps_fields", id, ifname))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Högsta antal MAC-adresser"));
            ui.add(egui::DragValue::new(&mut ps.max_macs).range(1..=4096))
                .on_hover_text(tr("Statiska och inlärda adresser räknas tillsammans."));
            ui.end_row();
            ui.label(tr("Vid överträdelse"));
            egui::ComboBox::from_id_salt(("ps_action", id, ifname))
                .selected_text(tr(ps.violation.label()))
                .show_ui(ui, |ui| {
                    for a in PortSecurityAction::ALL {
                        ui.selectable_value(&mut ps.violation, a, tr(a.label()));
                    }
                });
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut ps.sticky, tr("Sticky (lärda adresser stannar)"))
                .on_hover_text(tr(
                    "Utan sticky glöms en inlärd adress efter en stund utan trafik.",
                ));
            ui.end_row();
        });

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Tillåtna MAC-adresser")).strong());
    let mut del = None;
    if !ps.allowed.is_empty() {
        egui::Grid::new(("ps_allowed", id, ifname))
            .num_columns(2)
            .spacing([4.0, 4.0])
            .show(ui, |ui| {
                for (i, a) in ps.allowed.iter_mut().enumerate() {
                    ui.add(
                        egui::TextEdit::singleline(a)
                            .desired_width(150.0)
                            .hint_text("aa:bb:cc:dd:ee:ff"),
                    );
                    if !crate::model::mac_ok(a) {
                        ui.colored_label(red(ui), tr("Ogiltig adress."));
                    } else if ui
                        .small_button("×")
                        .on_hover_text(tr("Ta bort adressen"))
                        .clicked()
                    {
                        del = Some(i);
                    } else {
                        ui.label("");
                    }
                    ui.end_row();
                }
            });
    }
    if let Some(i) = del {
        ps.allowed.remove(i);
    }
    if ui.button(tr("+ Lägg till adress")).clicked() {
        ps.allowed.push(String::new());
    }
    if kind == NodeKind::OvsSwitch {
        ui.weak(tr(
            "Open vSwitch bygger reglerna som flöden. Överträdelserna räknas i släppregeln.",
        ));
    } else {
        ui.weak(tr(
            "Linuxbryggan bygger reglerna med nftables. Överträdelserna loggas i kärnloggen.",
        ));
    }
    if ps.violation == PortSecurityAction::Shutdown {
        ui.weak(tr(
            "Vid en överträdelse stänger en vakt av porten. Vakten kontrollerar att porten hör till \
             labbets switch innan den stängs.",
        ));
    }

    if !info.applied {
        ui.weak(tr(
            "Bygg nätet för att se inlärda adresser, överträdelser och portens läge.",
        ));
        return;
    }
    let Some(index) = index else {
        ui.weak(tr("Porten har ingen byggd plats i switchen än."));
        return;
    };

    ui.add_space(6.0);
    let lkey = format!("pslinks:{id:?}");
    want(actions, lkey.clone(), crate::inspect::links_argv(None), 3_000);
    let up = info
        .reads
        .get(&lkey)
        .filter(|o| o.error.is_none())
        .and_then(|o| crate::inspect::parse_links(&o.text).ok())
        .and_then(|links| links.into_iter().find(|l| l.name == ifname).map(|l| l.admin_up));

    let state = if kind == NodeKind::OvsSwitch {
        let key = format!("psovs:{id:?}");
        want(
            actions,
            key.clone(),
            vec!["ovs-ofctl".into(), "dump-flows".into(), br.into()],
            3_000,
        );
        // Utdata skriver portens nummer, så namnlistan läses också.
        let pkey = format!("psovsports:{id:?}");
        want(actions, pkey.clone(), portsecurity::ovs_ports_argv(), 5_000);
        let ports = info
            .reads
            .get(&pkey)
            .filter(|o| o.error.is_none())
            .map(|o| portsecurity::parse_ovs_ports(&o.text))
            .unwrap_or_default();
        info.reads
            .get(&key)
            .filter(|o| o.error.is_none())
            .map(|o| portsecurity::parse_ovs(&o.text, &ports))
            .and_then(|m| m.get(ifname).cloned())
            .unwrap_or_default()
    } else {
        let key = format!("ps:{id:?}");
        want(
            actions,
            key.clone(),
            vec![
                "nft".into(),
                "-j".into(),
                "list".into(),
                "table".into(),
                "bridge".into(),
                portsecurity::table_name(id),
            ],
            3_000,
        );
        info.reads
            .get(&key)
            .filter(|o| o.error.is_none())
            .and_then(|o| portsecurity::parse_table(&o.text).ok())
            .and_then(|v| v.get(index).cloned())
            .unwrap_or_default()
    };

    egui::Grid::new(("ps_live", id, ifname))
        .num_columns(2)
        .spacing([8.0, 2.0])
        .show(ui, |ui| {
            ui.weak(tr("Läge"));
            match up {
                Some(true) => ui.label(tr("uppe")),
                Some(false) => ui.label(RichText::new(tr("nere")).color(red(ui))),
                None => ui.weak(tr("okänt")),
            };
            ui.end_row();
            ui.weak(tr("Överträdelser"));
            ui.label(state.violations.to_string());
            ui.end_row();
        });
    if up == Some(false) && ps.violation == PortSecurityAction::Shutdown {
        ui.colored_label(
            red(ui),
            tr("Porten är nere. Om port security stängde av den öppnar Återställ port den igen."),
        );
    }

    let statics: Vec<String> = ps.allowed.iter().filter_map(|a| mac_normalized(a)).collect();
    let sticky: Vec<&str> = state
        .learned
        .iter()
        .filter(|m| m.sticky)
        .map(|m| m.mac.as_str())
        .collect();
    let dynamic: Vec<&str> = state
        .learned
        .iter()
        .filter(|m| !m.sticky)
        .map(|m| m.mac.as_str())
        .collect();
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Inlärda adresser")).strong());
    let list = |ui: &mut egui::Ui, what: &str, macs: &[&str]| {
        ui.horizontal_wrapped(|ui| {
            ui.weak(format!("{what}:"));
            if macs.is_empty() {
                ui.label("-");
            } else {
                ui.label(RichText::new(macs.join(", ")).monospace());
            }
        });
    };
    ui.horizontal_wrapped(|ui| {
        ui.weak(tr("Statiska:"));
        if statics.is_empty() {
            ui.label("-");
        } else {
            ui.label(RichText::new(statics.join(", ")).monospace());
        }
    });
    list(ui, tr("Sticky"), &sticky);
    list(ui, tr("Dynamiska"), &dynamic);

    if kind != NodeKind::OvsSwitch {
        ui.add_space(6.0);
        ui.label(RichText::new(tr("Senaste överträdelserna")).strong());
        let key = format!("pslog:{id:?}");
        want(actions, key.clone(), vec!["dmesg".into()], 5_000);
        match info.reads.get(&key) {
            Some(o) if o.error.is_some() => {
                ui.colored_label(red(ui), tr("Det gick inte att läsa kärnloggen."));
            }
            Some(o) => {
                let logs = portsecurity::parse_log(&o.text, ifname);
                if logs.is_empty() {
                    ui.weak(tr("Inga överträdelser har loggats."));
                } else {
                    let start = logs.len().saturating_sub(5);
                    egui::ScrollArea::vertical()
                        .id_salt(("ps_log", id, ifname))
                        .max_height(110.0)
                        .show(ui, |ui| {
                            for l in &logs[start..] {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&l.time).weak().small().monospace());
                                    ui.label(mono(&l.text));
                                });
                            }
                        });
                }
            }
            None => {
                ui.spinner();
            }
        }
    } else {
        ui.weak(tr(
            "Open vSwitch skriver inte överträdelserna i kärnloggen. Räknaren ovan visar hur \
             många paket som har stoppats.",
        ));
    }

    ui.add_space(6.0);
    let can = info.applied && !ifname.is_empty();
    if ui
        .add_enabled(can, egui::Button::new(tr("Återställ port")))
        .on_hover_text(tr(
            "Tömmer de inlärda adresserna, nollställer överträdelserna och slår på porten igen.",
        ))
        .on_disabled_hover_text(tr("Bygg nätet först."))
        .clicked()
    {
        actions.push(InspectorAction::PortSecurityReset {
            node: id,
            ifname: ifname.to_string(),
        });
    }
}

/// Tjänster på en nod: motor, port och egen HTML, samt läget, de senaste
/// loggraderna och en knapp som startar om tjänsten.
#[allow(clippy::too_many_arguments)]
pub(super) fn services_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    candidates: &[balance::Candidate],
    roa_hints: &(Vec<crate::rpki::Roa>, Vec<String>),
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    domains: &[super::ad_section::Choice],
) {
    heading(ui, tr("Tjänster"));
    ui.weak(tr(
        "En tjänst körs inuti enhetens namnrymd, som en webbserver, DNS-server eller \
         lastbalanserare på en egen port. Konfiguration, zoner och loggar ligger under \
         /run/natlabb/svc, utom Bind9:s som ligger under /var/cache/bind/natlabb.",
    ));
    let mut del = None;
    let node = n.name.clone();
    let netns = n.netns().map(String::from);
    for (i, s) in n.ns.services.iter_mut().enumerate() {
        ui.group(|ui| {
            egui::Grid::new(("svc_grid", id, i))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Motor"));
                    egui::ComboBox::from_id_salt(("svc_engine", id, i))
                        .selected_text(tr(s.engine.label()))
                        .show_ui(ui, |ui| {
                            for e in ServiceEngine::for_kind(s.kind) {
                                ui.selectable_value(&mut s.engine, e, tr(e.label()));
                            }
                        });
                    ui.end_row();

                    if s.kind == ServiceKind::Mail {
                        ui.label(tr("Portar"));
                        ui.label(tr("SMTP 25, IMAP 143"));
                        ui.end_row();
                        return;
                    }
                    if matches!(
                        s.kind,
                        ServiceKind::Fileserver
                            | ServiceKind::Radius
                            | ServiceKind::Tacacs
                            | ServiceKind::DomainController
                    ) {
                        ui.label(tr("Port"));
                        ui.label(s.engine.port().to_string());
                        ui.end_row();
                        return;
                    }
                    // Övervakaren frågar andra och lyssnar inte själv.
                    if s.kind == ServiceKind::Monitor {
                        return;
                    }
                    ui.label(if s.kind == ServiceKind::Balancer {
                        tr("Frontend-port")
                    } else {
                        tr("Port")
                    });
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut s.port).range(0..=65535))
                            .on_hover_text(tr("0 = standardporten"));
                        if s.port == 0 {
                            ui.weak(format!("(port {})", services::port(s)));
                        }
                    });
                    ui.end_row();
                });
            if crate::webcert::supported(s) && s.kind != ServiceKind::AccessGateway {
                https_fields(ui, s, &node, id, i, info, actions);
            }
            match s.kind {
                ServiceKind::Dns => {
                    super::dns_section::service_fields(ui, s, id, i);
                    dnssec_fields(ui, s);
                    dns_fields(ui, s, id, i)
                }
                ServiceKind::Balancer => {
                    balancer_fields(ui, s, id, i, netns.as_deref(), candidates, info, actions)
                }
                ServiceKind::Web => {
                    ui.label(tr("Egen HTML"));
                    ui.add(
                        egui::TextEdit::multiline(&mut s.page)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY)
                            .desired_rows(4)
                            .hint_text(tr("tomt = en enkel sida med nodens namn och adress")),
                    );
                }
                ServiceKind::Database => database_fields(ui, s, id, i),
                ServiceKind::Proxy => proxy_fields(ui, s),
                ServiceKind::Vpn => vpn_fields(ui, s, id, i),
                ServiceKind::Ids => ids_fields(ui, s, id, i),
                ServiceKind::Ntp => mon::ntp_fields(ui, s),
                ServiceKind::Syslog => mon::syslog_fields(ui),
                ServiceKind::Snmp => mon::community_field(ui, s),
                ServiceKind::Monitor => mon::monitor_fields(ui, s),
                ServiceKind::Mail => mail_fields(ui, s, id, i),
                ServiceKind::Ldap => ldap_fields(ui, s, id, i),
                ServiceKind::Fileserver => {
                    if !super::ad_section::member_fields(ui, s, id, i, domains) {
                        share_fields(ui, s, id, i);
                    }
                }
                ServiceKind::DomainController => {
                    super::ad_section::dc_fields(ui, s, &node, id, i, info, actions);
                }
                ServiceKind::Radius => radius_fields(ui, s, id, i),
                ServiceKind::Tacacs => tacacs_fields(ui, &mut s.tacacs, id, i),
                ServiceKind::FlowCollector => super::flode_ui::collector_fields(ui),
                ServiceKind::Pbx => super::voip_section::pbx_fields(ui, s),
                ServiceKind::Rpki => rpki_fields(ui, s, id, i, roa_hints),
                ServiceKind::AccessGateway => {
                    ui.weak(tr("Släpper in efter certifikat och grupp på port 443."));
                    if ui.button(tr("Öppna Zero trust")).clicked() {
                        actions.push(InspectorAction::OpenZeroTrust);
                    }
                }
                ServiceKind::Siem => {
                    ui.weak(tr("Tar emot syslog på UDP och TCP 514."));
                }
                ServiceKind::Prometheus => super::mat_ui::prom_fields(ui, &mut s.prometheus, actions),
                // Mäklarens fält har en egen sektion (se `inspector_iot`).
                ServiceKind::Mqtt => {}
                ServiceKind::Waf => super::waf_section::fields(ui, s, id, i, candidates, actions),
            }

            if let Some(dir) = crate::svcdata::dir(s, info.data_lab, &node) {
                data_live(ui, &dir, id, i, info, actions);
            }

            // Läget: pid-filen svarar bara när tjänsten kör.
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if info.applied {
                    let key = format!("svc-run:{id:?}:{i}");
                    want(actions, key.clone(), services::check_argv_for(&node, s, i), 2_000);
                    match info.reads.get(&key) {
                        Some(o) if o.error.is_none() => {
                            ui.colored_label(Color32::from_rgb(80, 200, 110), tr("kör"));
                        }
                        Some(_) => {
                            ui.colored_label(red(ui), tr("kör inte"));
                        }
                        None => {
                            ui.weak(tr("Läser av..."));
                        }
                    }
                } else {
                    ui.weak(tr("Bygg nätet för att se om tjänsten kör."));
                }
                if ui
                    .add_enabled(info.applied, egui::Button::new(tr("Starta om")))
                    .on_hover_text(tr("Stoppar och startar tjänsten"))
                    .clicked()
                {
                    actions.push(InspectorAction::ServiceRestart { node: id, index: i });
                }
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Ta bort tjänsten"))
                    .clicked()
                {
                    del = Some(i);
                }
            });

            // Larmen: Suricatas `eve.json` eller Snorts `alert`, läst genom
            // hjälpprocessen och omskriven till en rad per larm.
            if s.kind == ServiceKind::Ids {
                ids_alerts(ui, s, &node, id, i, info, actions);
            }

            // Handskakningen: WireGuard svarar med `wg show wg0
            // latest-handshakes`; OpenVPN har ingen sådan lista.
            if crate::vpn::is_wireguard(s) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(tr("Handskakning")).strong());
                    if !info.applied {
                        ui.weak(tr("Bygg nätet för att se handskakningen."));
                    } else if let Some(ns) = netns.as_deref() {
                        let key = format!("svc-wg:{id:?}:{i}");
                        want(actions, key.clone(), crate::vpn::handshake_argv(ns, s), 2_000);
                        match info.reads.get(&key) {
                            Some(o) if o.error.is_none() => {
                                ui.label(trl(&crate::vpn::handshake_text(&o.text, now_secs())));
                            }
                            Some(_) => {
                                ui.weak(tr("Tunneln är inte uppe."));
                            }
                            None => {
                                ui.weak(tr("Läser av..."));
                            }
                        }
                    } else {
                        ui.weak(tr("Noden kör i datorns namnrymd."));
                    }
                });
            } else if crate::vpn::is_openvpn(s) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(tr("Handskakning")).strong());
                    ui.weak(tr(
                        "OpenVPN har ingen handskakningslista; läget syns i error.log.",
                    ));
                });
            }
            // IPsec: säkerhetsassociationerna (IKE-SA och CHILD-SA) och
            // räknarna, med `swanctl --list-sas` mot nodens vici-socket.
            if crate::ipsec::is_ipsec(s) {
                ipsec_live(ui, s, id, i, &node, info, actions);
            }

            if crate::ntp::is_ntp(s) {
                mon::ntp_live(ui, &node, i, info, actions);
            }
            if crate::syslog::is_syslog(s) {
                mon::syslog_live(ui, &node, i, info, actions);
            }
            if crate::monitor::is_monitor(s) {
                mon::monitor_live(ui, &node, i, info, actions);
            }

            // Loggarna läses genom hjälpprocessen (under /run/natlabb/svc eller
            // /var/cache/bind/natlabb för Bind9).
            let logs = services::log_paths_for(&n.name, s, i);
            egui::CollapsingHeader::new(tr("Senaste loggraderna"))
                .id_salt(("svc_log", id, i))
                .show(ui, |ui| {
                    if !info.applied {
                        ui.weak(tr("Nätet är inte byggt."));
                        return;
                    }
                    if logs.is_empty() {
                        ui.weak(tr("Tjänsten skriver ingen loggfil."));
                        return;
                    }
                    for (name, path) in &logs {
                        let key = format!("svc-{name}:{id:?}:{i}");
                        want(
                            actions,
                            key.clone(),
                            vec!["tail".into(), "-n".into(), "40".into(), path.clone()],
                            2_000,
                        );
                        ui.label(RichText::new(*name).weak().small());
                        match info.reads.get(&key) {
                            Some(o) if o.error.is_none() => {
                                if o.text.trim().is_empty() {
                                    ui.weak(tr("Tomt än."));
                                } else {
                                    egui::ScrollArea::vertical()
                                        .id_salt(("svc_log_s", id, i, name))
                                        .max_height(140.0)
                                        .show(ui, |ui| {
                                            ui.label(mono(o.text.clone()));
                                        });
                                }
                            }
                            Some(_) => {
                                ui.weak(tr("Ingen logg än."));
                            }
                            None => {
                                ui.spinner();
                            }
                        }
                    }
                });
        });
    }
    if let Some(i) = del {
        n.ns.services.remove(i);
    }
    if n.creates_netns() {
        ui.menu_button(tr("+ Lägg till tjänst"), |ui| {
            if ui.button(tr("Webbserver")).clicked() {
                ui.close();
                n.ns.services.push(Service::default());
            }
            if ui.button(tr("DNS-server")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Dns,
                    engine: ServiceEngine::Bind9,
                    ..Service::default()
                });
            }
            if ui.button(tr("Databasserver")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Database,
                    engine: ServiceEngine::Postgres,
                    database: "natlabb".into(),
                    db_user: "natlabb".into(),
                    db_password: "natlabb".into(),
                    ..Service::default()
                });
            }
            if ui
                .button(tr("IPsec"))
                .on_hover_text(tr(
                    "En IPsec-tunnel (strongSwan) mot en annan gateway. Slår på vidarebefordran.",
                ))
                .clicked()
            {
                n.ns.forwarding = true;
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Vpn,
                    engine: ServiceEngine::Strongswan,
                    ..Service::default()
                });
            }
            if ui.button(tr("E-postserver")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Mail,
                    engine: ServiceEngine::Postfix,
                    data_id: crate::svcdata::new_id(),
                    ..Service::default()
                });
            }
            if ui.button(tr("Katalogserver")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Ldap,
                    engine: ServiceEngine::Slapd,
                    ..Service::default()
                });
            }
            if ui.button(tr("Domänkontrollant")).clicked() {
                ui.close();
                n.ns.services.push(crate::ad::new_service());
            }
            if ui.button(tr("Filserver")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Fileserver,
                    engine: ServiceEngine::Samba,
                    data_id: crate::svcdata::new_id(),
                    ..Service::default()
                });
            }
            if ui.button(tr("Telefonväxel")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Pbx,
                    engine: ServiceEngine::Asterisk,
                    ..Service::default()
                });
            }
            if ui.button(tr("MQTT-mäklare")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Mqtt,
                    engine: ServiceEngine::Mosquitto,
                    https: true,
                    ..Service::default()
                });
            }
            if ui.button(tr("RADIUS-server")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Radius,
                    engine: ServiceEngine::Freeradius,
                    ..Service::default()
                });
            }
            if ui.button(tr("TACACS+-server")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Tacacs,
                    engine: ServiceEngine::Tacacs,
                    ..Service::default()
                });
            }
            if ui
                .button(tr("RPKI-server"))
                .on_hover_text(tr(
                    "Svarar routrarna vilket AS som får annonsera vilka nät (stayrtr).",
                ))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Rpki,
                    engine: ServiceEngine::Stayrtr,
                    ..Service::default()
                });
            }
            if ui.button(tr("Proxyserver")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Proxy,
                    engine: ServiceEngine::Squid,
                    ..Service::default()
                });
            }
            if ui
                .button(tr("Tidsserver"))
                .on_hover_text(tr("NTP med chrony. Datorns klocka ändras aldrig."))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Ntp,
                    engine: ServiceEngine::Chrony,
                    ..Service::default()
                });
            }
            if ui
                .button(tr("Loggserver"))
                .on_hover_text(tr("Syslog med rsyslog på UDP och TCP 514"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Syslog,
                    engine: ServiceEngine::Rsyslog,
                    ..Service::default()
                });
            }
            if ui
                .button("SIEM")
                .on_hover_text(tr("Samlar loggar, kör regler och larmar"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Siem,
                    engine: ServiceEngine::Siem,
                    ..Service::default()
                });
            }
            if ui
                .button(tr("Flödesinsamlare"))
                .on_hover_text(tr("Tar emot NetFlow, IPFIX och sFlow"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::FlowCollector,
                    engine: ServiceEngine::Flowcollector,
                    ..Service::default()
                });
            }
            if ui
                .button(tr("Åtkomstgateway"))
                .on_hover_text(tr("Zero trust: nginx med klientcertifikat och grupper"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::AccessGateway,
                    engine: ServiceEngine::Nginx,
                    zt: Some(Default::default()),
                    ..Service::default()
                });
            }
            if ui
                .button(tr("Webbrandvägg"))
                .on_hover_text(tr("nginx med ModSecurity framför webbservrarna"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Waf,
                    engine: ServiceEngine::Nginx,
                    waf: Some(Default::default()),
                    ..Service::default()
                });
            }
            if ui
                .button("Prometheus")
                .on_hover_text(tr("Samlar mätvärden från enheterna och larmar"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Prometheus,
                    engine: ServiceEngine::Prometheus,
                    ..Service::default()
                });
            }
            if ui
                .button(tr("SNMP-agent"))
                .on_hover_text(tr("snmpd, bara läsning"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Snmp,
                    engine: ServiceEngine::Snmpd,
                    ..Service::default()
                });
            }
            if ui
                .button(tr("Övervakning"))
                .on_hover_text(tr("Frågar SNMP-agenter och larmar"))
                .clicked()
            {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Monitor,
                    engine: ServiceEngine::Netsnmp,
                    ..Service::default()
                });
            }
            if ui.button(tr("IDS/IPS")).clicked() {
                ui.close();
                n.ns.services.push(Service {
                    kind: ServiceKind::Ids,
                    engine: ServiceEngine::Suricata,
                    ids_rules: crate::ids::default_rules(),
                    ..Service::default()
                });
            }
        });
    }
}

/// Var filerna eller breven sparas, hur mycket som ligger där och knappen som
/// tar bort dem.
fn data_live(
    ui: &mut egui::Ui,
    dir: &str,
    id: NodeId,
    i: usize,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let mail = dir.ends_with("/brev");
    ui.add_space(4.0);
    ui.label(
        RichText::new(if mail {
            tr("Sparade brev")
        } else {
            tr("Sparade filer")
        })
        .strong(),
    );
    ui.label(mono(dir));
    let key = format!("svc-data:{id:?}:{i}");
    want(actions, key.clone(), crate::svcdata::info_argv(dir), 5_000);
    let entry = info
        .reads
        .get(&key)
        .filter(|o| o.error.is_none())
        .map(|o| crate::svcdata::parse(&o.text).into_iter().next());
    match entry {
        Some(Some(e)) => ui.label(e.size()),
        Some(None) => ui.weak(tr("Inget sparat än.")),
        None => ui.weak(tr("Storleken visas när programmet är anslutet.")),
    };
    let label = if mail {
        tr("Töm brevlådorna…")
    } else {
        tr("Töm filerna…")
    };
    if ui
        .button(label)
        .on_hover_text(tr("Finns kvar vid ombyggnad och rivning tills du tömmer här."))
        .clicked()
    {
        actions.push(InspectorAction::DataClear { node: id, index: i });
    }
}

/// Databasnamn, användare, lösenord, tillåtna nät och SQL för en
/// databasserver (PostgreSQL). Tomma fält betyder standardvärdena, som står
/// som ledtrådar.
fn database_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    ui.add_space(4.0);
    egui::Grid::new(("db_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Databas"));
            ui.add(
                egui::TextEdit::singleline(&mut s.database)
                    .desired_width(150.0)
                    .hint_text("natlabb"),
            )
            .on_hover_text(tr("Tomt = natlabb"));
            ui.end_row();
            ui.label(tr("Användare"));
            ui.add(
                egui::TextEdit::singleline(&mut s.db_user)
                    .desired_width(150.0)
                    .hint_text("natlabb"),
            )
            .on_hover_text(tr("Tomt = natlabb. Bara gemener, siffror och _"));
            ui.end_row();
            ui.label(tr("Lösenord"));
            ui.add(
                egui::TextEdit::singleline(&mut s.db_password)
                    .desired_width(150.0)
                    .password(true)
                    .hint_text("natlabb"),
            )
            .on_hover_text(tr("Tomt = natlabb"));
            ui.end_row();
        });

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Tillåtna nät")).strong());
    ui.weak(tr(
        "Nät som får ansluta till databasen, t.ex. 10.0.0.0/24. Utan nät får bara noden själv ansluta.",
    ));
    let mut del = None;
    for (ni, net) in s.allowed_networks.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(net)
                    .desired_width(150.0)
                    .hint_text("10.0.0.0/24"),
            );
            if ui.small_button("×").on_hover_text(tr("Ta bort nätet")).clicked() {
                del = Some(ni);
            }
        });
    }
    if let Some(ni) = del {
        s.allowed_networks.remove(ni);
    }
    if ui.button(tr("+ Lägg till nät")).clicked() {
        s.allowed_networks.push(String::new());
    }

    ui.add_space(4.0);
    ui.label(RichText::new(tr("SQL vid start")).strong());
    ui.add(
        egui::TextEdit::multiline(&mut s.sql)
            .font(egui::TextStyle::Monospace)
            .desired_width(f32::INFINITY)
            .desired_rows(5)
            .hint_text(tr("CREATE TABLE ...")),
    );
    ui.weak(tr(
        "Körs mot databasen varje gång servern startar, som användaren.",
    ));
}

/// Domänen och brevlådorna för en e-postserver.
fn mail_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(tr("Domän"));
        ui.add(
            egui::TextEdit::singleline(&mut s.mail_domain)
                .desired_width(150.0)
                .hint_text(crate::mail::DEFAULT_DOMAIN),
        )
        .on_hover_text(tr(
            "Adresserna blir brevlåda@domän. Lägg en MX-post för domänen i DNS-servern",
        ));
    });
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Brevlådor")).strong());
    account_fields(
        ui,
        &mut s.accounts,
        id,
        i,
        false,
        false,
        tr("+ Lägg till brevlåda"),
    );
    ui.weak(tr(
        "Tomt lösenord = natlabb. Breven sparas när nätet byggs om eller rivs.",
    ));
}

/// En rad per konto: namn, eventuellt fullständigt namn och lösenord.
pub(super) fn account_fields(
    ui: &mut egui::Ui,
    accounts: &mut Vec<Account>,
    id: NodeId,
    i: usize,
    full_name: bool,
    vlan: bool,
    add: &str,
) {
    let mut del = None;
    for (ai, a) in accounts.iter_mut().enumerate() {
        ui.push_id(("account", id, i, ai), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut a.name)
                        .desired_width(if vlan { 74.0 } else { 90.0 })
                        .hint_text(tr("namn")),
                );
                if full_name {
                    ui.add(
                        egui::TextEdit::singleline(&mut a.full_name)
                            .desired_width(130.0)
                            .hint_text(tr("fullständigt namn")),
                    );
                }
                ui.add(
                    egui::TextEdit::singleline(&mut a.password)
                        .desired_width(if vlan { 74.0 } else { 90.0 })
                        .password(true)
                        .hint_text(tr("lösenord")),
                );
                if vlan {
                    vlan_value(ui, &mut a.vlan, tr("VLAN för användaren. 0 = portens eget"));
                    let mut admin = a.level == Some(15);
                    if ui
                        .checkbox(&mut admin, "15")
                        .on_hover_text(tr("Får logga in på routrar och switchar med nivå 15."))
                        .changed()
                    {
                        a.level = admin.then_some(15);
                    }
                }
                if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                    del = Some(ai);
                }
            });
        });
    }
    if let Some(ai) = del {
        accounts.remove(ai);
    }
    if ui.button(add).clicked() {
        accounts.push(Account::default());
    }
}

/// Bas-DN, användare och grupper för en katalogserver.
fn ldap_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(tr("Bas-DN"));
        ui.add(
            egui::TextEdit::singleline(&mut s.base_dn)
                .desired_width(180.0)
                .hint_text(crate::ldap::DEFAULT_BASE_DN),
        )
        .on_hover_text(tr("Roten i katalogen. Bara dc-led, t.ex. dc=skolan,dc=lab"));
    });
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Användare")).strong());
    account_fields(
        ui,
        &mut s.accounts,
        id,
        i,
        true,
        false,
        tr("+ Lägg till användare"),
    );
    ui.weak(tr(
        "Inloggning: uid=namn,ou=users och bas-DN. Tomt lösenord = natlabb.",
    ));

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Grupper")).strong());
    let users: Vec<String> = s
        .accounts
        .iter()
        .map(|a| a.name.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    let mut del = None;
    for (gi, g) in s.groups.iter_mut().enumerate() {
        ui.push_id(("group", id, i, gi), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut g.name)
                        .desired_width(90.0)
                        .hint_text(tr("gruppnamn")),
                );
                for u in &users {
                    let mut member = g.members.contains(u);
                    if ui.checkbox(&mut member, u).changed() {
                        if member {
                            g.members.push(u.clone());
                        } else {
                            g.members.retain(|m| m != u);
                        }
                    }
                }
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Ta bort gruppen"))
                    .clicked()
                {
                    del = Some(gi);
                }
            });
        });
    }
    if let Some(gi) = del {
        s.groups.remove(gi);
    }
    if ui.button(tr("+ Lägg till grupp")).clicked() {
        s.groups.push(LdapGroup::default());
    }
}

/// Användare och delad hemlighet för en RADIUS-server.
/// Ett VLAN-nummer, 0 = inget.
pub(super) fn vlan_value(ui: &mut egui::Ui, v: &mut Option<u16>, hover: &str) {
    let mut n = v.unwrap_or(0);
    if ui
        .add(egui::DragValue::new(&mut n).range(0..=4094).prefix("VLAN "))
        .on_hover_text(hover)
        .changed()
    {
        *v = (n != 0).then_some(n);
    }
}

fn radius_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Användare")).strong());
    account_fields(
        ui,
        &mut s.accounts,
        id,
        i,
        false,
        true,
        tr("+ Lägg till användare"),
    );
    ui.weak(tr("Tomt lösenord = natlabb."));

    ui.add_space(4.0);
    ui.label(RichText::new(tr("MAC-adresser")).strong());
    ui.weak(tr(
        "Får logga in utan 802.1X. Adresser går att härma, så det är ett svagt skydd.",
    ));
    let mut del = None;
    for (j, m) in s.mac_accounts.iter_mut().enumerate() {
        ui.push_id(("mac", id, i, j), |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut m.mac)
                        .desired_width(135.0)
                        .hint_text("02:00:00:00:00:01"),
                );
                if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                    del = Some(j);
                }
            });
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut m.name)
                        .desired_width(135.0)
                        .hint_text(tr("namn")),
                );
                vlan_value(ui, &mut m.vlan, tr("VLAN för enheten. 0 = portens eget"));
            });
        });
    }
    if let Some(j) = del {
        s.mac_accounts.remove(j);
    }
    if ui.button(tr("+ Lägg till MAC-adress")).clicked() {
        s.mac_accounts.push(Default::default());
    }

    ui.horizontal(|ui| {
        ui.label(tr("Delad hemlighet"));
        ui.add(
            egui::TextEdit::singleline(&mut s.radius_secret)
                .desired_width(130.0)
                .password(true)
                .hint_text(crate::radius::DEFAULT_SECRET),
        )
        .on_hover_text(tr(
            "Ska vara densamma på switcharna. Bara bokstäver, siffror och . _ -",
        ));
    });
    ui.weak(tr(
        "Slå på 802.1X på switchens portar och logga in på datorns ände av kabeln.",
    ));
}

/// Nyckel, grupper och användare för TACACS+-servern.
fn tacacs_fields(ui: &mut egui::Ui, t: &mut crate::aaa::TacacsConfig, id: NodeId, i: usize) {
    use crate::aaa::{TacacsGroup, TacacsUser};
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(tr("Delad nyckel"));
        ui.add(
            egui::TextEdit::singleline(&mut t.key)
                .password(true)
                .desired_width(120.0),
        )
        .on_hover_text(tr(
            "Ska vara densamma på routrarna. Bara bokstäver, siffror och . _ -",
        ));
    });
    ui.label(RichText::new(tr("Grupper")).strong());
    let mut del = None;
    for (gi, g) in t.groups.iter_mut().enumerate() {
        ui.push_id(("tacacs_group", id, i, gi), |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut g.name)
                        .hint_text(tr("gruppnamn"))
                        .desired_width(80.0),
                );
                ui.add(egui::DragValue::new(&mut g.privilege).range(0..=15))
                    .on_hover_text(tr("Nivå 0-15"));
                if ui.small_button("×").on_hover_text(tr("Ta bort gruppen")).clicked() {
                    del = Some(gi);
                }
            });
            let mut rules = g.commands.join("\n");
            if ui
                .add(
                    egui::TextEdit::multiline(&mut rules)
                        .hint_text(tr("tom = allt"))
                        .desired_rows(1)
                        .desired_width(140.0),
                )
                .on_hover_text(tr(
                    "En regel per rad: permit eller deny och början av kommandot. Utan regler får gruppen köra allt.",
                ))
                .changed()
            {
                g.commands = if rules.is_empty() {
                    Vec::new()
                } else {
                    rules.split('\n').map(String::from).collect()
                };
            }
        });
    }
    if let Some(gi) = del {
        t.groups.remove(gi);
    }
    if ui.button(tr("+ Lägg till grupp")).clicked() {
        t.groups.push(TacacsGroup {
            name: String::new(),
            privilege: 15,
            commands: Vec::new(),
        });
    }
    ui.label(RichText::new(tr("Användare")).strong());
    let mut del = None;
    let groups: Vec<String> = t.groups.iter().map(|g| g.name.clone()).collect();
    for (ui_index, u) in t.users.iter_mut().enumerate() {
        ui.push_id(("tacacs_user", id, i, ui_index), |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut u.name)
                        .hint_text(tr("namn"))
                        .desired_width(80.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut u.password)
                        .password(true)
                        .hint_text(tr("lösenord"))
                        .desired_width(80.0),
                );
                if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                    del = Some(ui_index);
                }
            });
            egui::ComboBox::from_id_salt("group")
                .selected_text(u.group.clone())
                .width(110.0)
                .show_ui(ui, |ui| {
                    for g in &groups {
                        ui.selectable_value(&mut u.group, g.clone(), g);
                    }
                });
        });
    }
    if let Some(ui_index) = del {
        t.users.remove(ui_index);
    }
    if ui.button(tr("+ Lägg till användare")).clicked() {
        t.users.push(TacacsUser {
            name: String::new(),
            password: String::new(),
            group: groups.first().cloned().unwrap_or_default(),
        });
    }
}

/// ROA:erna för en RPKI-server.
fn rpki_fields(
    ui: &mut egui::Ui,
    s: &mut Service,
    id: NodeId,
    i: usize,
    hints: &(Vec<crate::rpki::Roa>, Vec<String>),
) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("ROA:er")).strong());
    ui.weak(tr(
        "Vilket AS som får annonsera ett nät. Max 0 = bara nätets längd.",
    ));
    let mut del = None;
    egui::Grid::new(("roa_grid", id, i))
        .num_columns(4)
        .spacing([4.0, 4.0])
        .show(ui, |ui| {
            ui.weak(tr("Nät"));
            ui.weak(tr("Max"));
            ui.weak(tr("AS"));
            ui.end_row();
            for (j, r) in s.roas.iter_mut().enumerate() {
                ui.add(
                    egui::TextEdit::singleline(&mut r.prefix)
                        .desired_width(110.0)
                        .hint_text("203.0.113.0/24"),
                );
                ui.add(egui::DragValue::new(&mut r.max_length).range(0..=128));
                ui.add(egui::DragValue::new(&mut r.asn).range(1..=u32::MAX - 1));
                if ui.small_button("×").on_hover_text(tr("Ta bort ROA:n")).clicked() {
                    del = Some(j);
                }
                ui.end_row();
            }
        });
    if let Some(j) = del {
        s.roas.remove(j);
    }
    ui.horizontal_wrapped(|ui| {
        if ui.button(tr("+ Lägg till ROA")).clicked() {
            s.roas.push(crate::rpki::Roa {
                asn: 65001,
                ..Default::default()
            });
        }
        if ui
            .button(tr("Föreslå ROA:er"))
            .on_hover_text(tr(
                "Ersätter listan med en ROA för varje nät som BGP-routrarna annonserar.",
            ))
            .clicked()
        {
            s.roas = hints.0.clone();
        }
    });
    for h in &hints.1 {
        ui.weak(trf(format!("Föreslås inte: {h}.")));
    }
}

/// Lägesraderna för 802.1X på en kabelände: portens läge på switchen, eller
/// datorns inloggningslogg.
pub(super) fn dot1x_status(
    ui: &mut egui::Ui,
    id: NodeId,
    ifname: &str,
    index: Option<usize>,
    is_port: bool,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    if !info.applied {
        ui.weak(tr("Bygg nätet för att se läget för 802.1X."));
        return;
    }
    let (key, path, lines) = match (is_port, index) {
        (true, Some(i)) => (
            format!("dot1x-port:{id:?}:{ifname}"),
            format!("{}/eap{i}.status", crate::dot1x::switch_dir(id)),
            "8",
        ),
        (true, None) => {
            ui.weak(tr("Porten spärras när nätet byggs om."));
            return;
        }
        (false, _) => (
            format!("dot1x-login:{id:?}:{ifname}"),
            format!("{}/{ifname}.log", crate::dot1x::client_dir(id)),
            "8",
        ),
    };
    want(
        actions,
        key.clone(),
        vec!["tail".into(), "-n".into(), lines.into(), path],
        2_000,
    );
    ui.label(
        RichText::new(if is_port {
            tr("802.1X-läge")
        } else {
            tr("802.1X-logg")
        })
        .strong(),
    );
    match info.reads.get(&key) {
        Some(o) if o.error.is_none() => ui.label(mono(o.text.trim().to_string())),
        Some(_) => ui.weak(tr("Ingen inloggning är igång.")),
        None => ui.weak(tr("Läser av...")),
    };
}

/// Utdelningar, användare och tillåtna nät för en filserver.
fn share_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    let samba = s.engine == ServiceEngine::Samba;
    if samba {
        ui.add_space(4.0);
        ui.label(RichText::new(tr("Användare")).strong());
        account_fields(
            ui,
            &mut s.accounts,
            id,
            i,
            false,
            false,
            tr("+ Lägg till användare"),
        );
        ui.weak(tr("Tomt lösenord = natlabb."));
    }

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Utdelningar")).strong());
    let users: Vec<String> = s
        .accounts
        .iter()
        .map(|a| a.name.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    let mut del = None;
    for (si, sh) in s.shares.iter_mut().enumerate() {
        ui.push_id(("share", id, i, si), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut sh.name)
                        .desired_width(90.0)
                        .hint_text(tr("namn")),
                );
                ui.checkbox(&mut sh.read_only, tr("bara läsning"));
                if samba {
                    for u in &users {
                        let mut on = sh.users.contains(u);
                        if ui.checkbox(&mut on, u).changed() {
                            if on {
                                sh.users.push(u.clone());
                            } else {
                                sh.users.retain(|m| m != u);
                            }
                        }
                    }
                }
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Ta bort utdelningen"))
                    .clicked()
                {
                    del = Some(si);
                }
            });
        });
    }
    if let Some(si) = del {
        s.shares.remove(si);
    }
    if ui.button(tr("+ Lägg till utdelning")).clicked() {
        s.shares.push(Share::default());
    }
    ui.weak(if samba {
        tr("Ingen ikryssad användare = alla. Filerna sparas när nätet byggs om eller rivs.")
    } else {
        tr("NFS har ingen inloggning. Montera med mount -t nfs4 adress:/namn. Filerna sparas vid ombyggnad.")
    });

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Tillåtna nät")).strong());
    ui.weak(tr(
        "Nät som får ansluta, t.ex. 10.0.0.0/24. Utan nät får alla nät ansluta.",
    ));
    let mut del = None;
    for (ni, net) in s.allowed_networks.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(net)
                    .desired_width(150.0)
                    .hint_text("10.0.0.0/24"),
            );
            if ui.small_button("×").on_hover_text(tr("Ta bort nätet")).clicked() {
                del = Some(ni);
            }
        });
    }
    if let Some(ni) = del {
        s.allowed_networks.remove(ni);
    }
    if ui.button(tr("+ Lägg till nät")).clicked() {
        s.allowed_networks.push(String::new());
    }
}

/// Näten som får använda proxyn och domänerna den nekar. Tomma fält betyder
/// att alla nät får använda proxyn och att inget blockeras.
fn proxy_fields(ui: &mut egui::Ui, s: &mut Service) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Tillåtna nät")).strong());
    ui.weak(tr(
        "Nät som får använda proxyn, t.ex. 10.0.0.0/24. Utan nät får alla nät använda den.",
    ));
    let mut del = None;
    for (ni, net) in s.allowed_networks.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(net)
                    .desired_width(150.0)
                    .hint_text("10.0.0.0/24"),
            );
            if ui.small_button("×").on_hover_text(tr("Ta bort nätet")).clicked() {
                del = Some(ni);
            }
        });
    }
    if let Some(ni) = del {
        s.allowed_networks.remove(ni);
    }
    if ui.button(tr("+ Lägg till nät")).clicked() {
        s.allowed_networks.push(String::new());
    }

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Blockerade domäner")).strong());
    ui.weak(tr(
        "Domäner proxyn nekar, t.ex. exempel.se. En domän gäller också dess underdomäner.",
    ));
    let mut del = None;
    for (di, domain) in s.blocked_domains.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(domain)
                    .desired_width(150.0)
                    .hint_text(tr("exempel.se")),
            );
            if ui
                .small_button("×")
                .on_hover_text(tr("Ta bort domänen"))
                .clicked()
            {
                del = Some(di);
            }
        });
    }
    if let Some(di) = del {
        s.blocked_domains.remove(di);
    }
    if ui.button(tr("+ Lägg till domän")).clicked() {
        s.blocked_domains.push(String::new());
    }
}

/// Läge, gränssnitt och regler för en IDS/IPS. Reglerna går att slå av och på,
/// byta åtgärd på och redigera; samma text skrivs för Suricata och Snort.
fn ids_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    use crate::model::{IdsAction, IdsMode, IdsProto, IdsRule};
    ui.add_space(4.0);
    egui::Grid::new(("ids_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Läge"));
            egui::ComboBox::from_id_salt(("ids_mode", id, i))
                .selected_text(tr(s.ids_mode.label()))
                .show_ui(ui, |ui| {
                    for m in IdsMode::ALL {
                        ui.selectable_value(&mut s.ids_mode, m, tr(m.label()));
                    }
                });
            ui.end_row();

            if s.ids_mode == IdsMode::Ids {
                ui.label(tr("Lyssnar på"));
                ui.add(
                    egui::TextEdit::singleline(&mut s.ids_iface)
                        .desired_width(150.0)
                        .hint_text(crate::ids::DEFAULT_IFACE),
                )
                .on_hover_text(tr("Gränssnittet i enheten som motorn lyssnar på. Tomt = eth0"));
                ui.end_row();
            }
        });
    ui.weak(match s.ids_mode {
        IdsMode::Ids => tr(
            "IDS: motorn lyssnar på gränssnittet och skriver larm. Trafiken påverkas inte, och \
             en regel som stoppar blir ett larm.",
        ),
        IdsMode::Ips => tr(
            "IPS: motorn sitter inline (NFQUEUE) i en router eller brandvägg och stoppar trafik \
             som matchar en regel med åtgärden stoppa.",
        ),
    });

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Regler")).strong());
    ui.weak(tr(
        "Namn och text får bara ha vanliga tecken (inga citattecken, semikolon, snedstreck eller \
         lodstreck). Port 0 = alla portar.",
    ));
    let mut del = None;
    for (ri, r) in s.ids_rules.iter_mut().enumerate() {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut r.enabled, "")
                .on_hover_text(tr("Slå regeln av och på"));
            ui.add(
                egui::TextEdit::singleline(&mut r.name)
                    .desired_width(130.0)
                    .hint_text(tr("namn")),
            );
            egui::ComboBox::from_id_salt(("ids_action", id, i, ri))
                .width(70.0)
                .selected_text(tr(r.action.label()))
                .show_ui(ui, |ui| {
                    for a in IdsAction::ALL {
                        ui.selectable_value(&mut r.action, a, tr(a.label()));
                    }
                });
            egui::ComboBox::from_id_salt(("ids_proto", id, i, ri))
                .width(60.0)
                .selected_text(tr(r.proto.label()))
                .show_ui(ui, |ui| {
                    for p in IdsProto::ALL {
                        ui.selectable_value(&mut r.proto, p, tr(p.label()));
                    }
                });
            if r.proto.has_ports() {
                ui.add(egui::DragValue::new(&mut r.port).range(0..=65535))
                    .on_hover_text(tr("Målport, 0 = alla"));
            }
            ui.add(
                egui::TextEdit::singleline(&mut r.pattern)
                    .desired_width(110.0)
                    .hint_text(tr("text i innehållet")),
            )
            .on_hover_text(tr(
                "Text som ska finnas i paketet, t.ex. GET /admin. Tomt = ingen",
            ));
            if ui.small_button("×").on_hover_text(tr("Ta bort regeln")).clicked() {
                del = Some(ri);
            }
        });
    }
    if let Some(ri) = del {
        s.ids_rules.remove(ri);
    }
    ui.horizontal(|ui| {
        if ui.button(tr("+ Lägg till regel")).clicked() {
            s.ids_rules.push(IdsRule {
                name: tr("Ny regel").into(),
                ..IdsRule::default()
            });
        }
        if ui
            .button(tr("Standardregler"))
            .on_hover_text(tr("Ersätter reglerna med ICMP, telnet och ett HTTP-mönster"))
            .clicked()
        {
            s.ids_rules = crate::ids::default_rules();
        }
    });
}

/// Larmen från en IDS/IPS: de senaste överst, med stoppade paket markerade.
fn ids_alerts(
    ui: &mut egui::Ui,
    s: &Service,
    node: &str,
    id: NodeId,
    i: usize,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.label(RichText::new(tr("Larm")).strong());
    if !info.applied {
        ui.weak(tr("Bygg nätet för att se larmen."));
        return;
    }
    let (_, path) = crate::ids::alert_file(node, s, i);
    let key = format!("svc-alerts:{id:?}:{i}");
    want(
        actions,
        key.clone(),
        vec!["tail".into(), "-n".into(), "200".into(), path],
        2_000,
    );
    match info.reads.get(&key) {
        Some(o) if o.error.is_none() => {
            let alerts = crate::ids::parse_alerts(s.engine, &o.text);
            if alerts.is_empty() {
                ui.weak(tr("Inga larm än."));
            } else {
                ui.weak(trf(format!("{} larm (de senaste överst).", alerts.len())));
                egui::ScrollArea::vertical()
                    .id_salt(("ids_alerts", id, i))
                    .max_height(140.0)
                    .show(ui, |ui| {
                        for a in alerts.iter().rev().take(40) {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&a.time).weak().small().monospace());
                                ui.label(mono(&a.text));
                            });
                        }
                    });
            }
        }
        Some(_) => {
            ui.weak(tr("Ingen larmfil än."));
        }
        None => {
            ui.spinner();
        }
    }
}

/// Läge, tunneladress, nät och gateway för en VPN-gateway. Ett tomt fält
/// betyder att tunneln inte byggs, och valideringen varnar före bygget.
fn vpn_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    let ipsec = crate::ipsec::is_ipsec(s);
    ui.add_space(4.0);
    egui::Grid::new(("vpn_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Läge"));
            egui::ComboBox::from_id_salt(("vpn_mode", id, i))
                .selected_text(tr(s.vpn_mode.label()))
                .show_ui(ui, |ui| {
                    for m in VpnMode::ALL {
                        ui.selectable_value(&mut s.vpn_mode, m, tr(m.label()));
                    }
                });
            ui.end_row();

            // IPsec har ingen tunnelgränssnittsadress: kabeln mellan
            // gatewayerna bär tunneln.
            if !ipsec {
                ui.label(tr("Tunneladress"));
                ui.add(
                    egui::TextEdit::singleline(&mut s.vpn_address)
                        .desired_width(150.0)
                        .hint_text("10.99.0.1/24"),
                )
                .on_hover_text(tr("Gatewayns adress i tunneln med prefix, t.ex. 10.99.0.1/24"));
                ui.end_row();
            }

            // Bara fjärråtkomst kopplar upp sig mot en gateway.
            if !s.vpn_mode.is_site_to_site() {
                ui.label(tr("Gateway"));
                ui.add(
                    egui::TextEdit::singleline(&mut s.vpn_gateway)
                        .desired_width(150.0)
                        .hint_text("10.10.0.1"),
                )
                .on_hover_text(tr("Adressen eller namnet på gatewayn datorn kopplar upp sig mot"));
                ui.end_row();
            }
        });

    ui.add_space(4.0);
    ui.label(
        RichText::new(if ipsec {
            tr("Nät bakom gatewayn")
        } else {
            tr("Nät genom tunneln")
        })
        .strong(),
    );
    ui.weak(if ipsec {
        tr(
            "Nät (CIDR) bakom den här gatewayn, t.ex. 10.20.0.0/24. De är trafikväljarna som skyddas \
         av tunneln, och den andra sidan lägger en rutt hit.",
        )
    } else {
        tr(
            "Nät (CIDR) som gatewayn routar genom tunneln, t.ex. 10.20.0.0/24. Den andra sidan lägger \
         en rutt hit.",
        )
    });
    let mut del = None;
    for (ni, net) in s.vpn_networks.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(net)
                    .desired_width(150.0)
                    .hint_text("10.20.0.0/24"),
            );
            if ui.small_button("×").on_hover_text(tr("Ta bort nätet")).clicked() {
                del = Some(ni);
            }
        });
    }
    if let Some(ni) = del {
        s.vpn_networks.remove(ni);
    }
    if ui.button(tr("+ Lägg till nät")).clicked() {
        s.vpn_networks.push(String::new());
    }
    if ipsec {
        ipsec_fields(ui, s, id, i);
    }
}

/// Liveinfon för en IPsec-gateway: en rad med antal SA:er och räknare, och
/// `swanctl --list-sas` i sin helhet under en rubrik.
fn ipsec_live(
    ui: &mut egui::Ui,
    s: &Service,
    id: NodeId,
    i: usize,
    node: &str,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(tr("SA:er")).strong());
        if !info.applied {
            ui.weak(tr("Bygg nätet för att se SA:erna."));
            return;
        }
        let key = format!("svc-sas:{id:?}:{i}");
        want(
            actions,
            key.clone(),
            crate::ipsec::list_sas_argv(node, s, i),
            2_000,
        );
        match info.reads.get(&key) {
            Some(o) if o.error.is_none() => {
                ui.label(trl(&crate::ipsec::sa_summary(&o.text)));
            }
            Some(_) => {
                ui.weak(tr("Tunneln är inte uppe (charon svarar inte)."));
            }
            None => {
                ui.weak(tr("Läser av..."));
            }
        }
    });
    if s.ipsec_auth == IpsecAuth::Certificate
        && let Some(o) = info
            .reads
            .get(&format!("svc-sas:{id:?}:{i}"))
            .filter(|o| o.error.is_none())
    {
        if let Some(c) = crate::ipsec_cert::cert_info(&o.text) {
            for (label, value) in [
                (tr("Ämne"), &c.subject),
                (tr("Utfärdare"), &c.issuer),
                (tr("Giltigt till"), &c.not_after),
                (tr("SHA-256"), &c.fingerprint),
            ] {
                ui.weak(label);
                ui.add(egui::Label::new(mono(value.clone())).wrap());
            }
            if ui.button(tr("Kopiera CA-certifikatet")).clicked() {
                ui.ctx().copy_text(c.ca_pem.clone());
            }
        }
        if !o.text.contains("ESTABLISHED")
            && let Some(why) = crate::ipsec_cert::failure_reason(&o.text)
        {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                trf(format!("Inloggningen misslyckades: {why}.")),
            );
        }
    }
    egui::CollapsingHeader::new("swanctl --list-sas")
        .id_salt(("ipsec_sas", id, i))
        .show(ui, |ui| {
            let key = format!("svc-sas:{id:?}:{i}");
            match info.reads.get(&key) {
                Some(o) if o.error.is_none() => {
                    let text = crate::ipsec::clean_output(&o.text);
                    if text.is_empty() {
                        ui.weak(tr("Inga SA:er än."));
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt(("ipsec_sas_s", id, i))
                            .max_height(180.0)
                            .show(ui, |ui| {
                                ui.label(mono(text));
                            });
                    }
                }
                _ => {
                    ui.weak(tr("Ingen utskrift än."));
                }
            }
        });
}

/// Nätverksstart för en DHCP-pool: testavbilden eller egna filer.
fn pxe_fields(ui: &mut egui::Ui, s: &mut DhcpServer) {
    let mut on = s.pxe.is_some();
    if ui
        .checkbox(&mut on, tr("Nätverksstart (PXE)"))
        .on_hover_text(tr(
            "Servern delar också ut en startfil över TFTP. En VM med \"Starta från nätet\" hämtar den.",
        ))
        .changed()
    {
        s.pxe = on.then(Default::default);
    }
    let Some(p) = &mut s.pxe else {
        return;
    };
    for (label, value, hint) in [
        (tr("Kärna"), &mut p.kernel, tr("tom = testavbilden")),
        (tr("Initrd"), &mut p.initrd, "/boot/initrd.img"),
        (tr("Argument"), &mut p.cmdline, crate::pxe::DEFAULT_CMDLINE),
    ] {
        ui.label(label);
        ui.add(
            egui::TextEdit::singleline(value)
                .desired_width(145.0)
                .hint_text(trl(hint).into_owned()),
        );
    }
    for e in crate::pxe::errors(p) {
        ui.colored_label(red(ui), trl(&e));
    }
}

/// DNSSEC för Bind9: signera zonerna eller validera dem.
fn dnssec_fields(ui: &mut egui::Ui, s: &mut Service) {
    if s.engine != ServiceEngine::Bind9 {
        return;
    }
    ui.checkbox(&mut s.dnssec_sign, tr("Signera zonerna"))
        .on_hover_text(tr(
            "DNSSEC: zonerna signeras vid varje bygge med en ny nyckel som inte sparas.",
        ));
    if s.dnssec_sign {
        ui.checkbox(&mut s.dnssec_broken, tr("Trasig signatur"))
            .on_hover_text(tr(
                "Signaturerna har redan gått ut: en validerande resolver svarar SERVFAIL, \
                 dig +cd svarar ändå.",
            ));
    }
    ui.checkbox(&mut s.dnssec_validate, tr("Validera DNSSEC"))
        .on_hover_text(tr(
            "Gör servern till en validerande resolver för labbets signerade zoner. Sätt den som \
             namnserver på datorerna.",
        ));
}

/// HTTPS: på eller av, vilket certifikat och, när nätet är byggt, vad det
/// innehåller. Den privata nyckeln läses aldrig.
fn https_fields(
    ui: &mut egui::Ui,
    s: &mut Service,
    node: &str,
    id: NodeId,
    i: usize,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    if s.kind == ServiceKind::Mqtt {
        ui.checkbox(&mut s.https, tr("TLS (port 8883)")).on_hover_text(tr(
            "Mäklaren får ett certifikat från labbets CA, och enheterna kontrollerar det.",
        ));
    } else {
        ui.checkbox(&mut s.https, tr("HTTPS (port 443)"))
            .on_hover_text(trl(crate::webcert::hint()).into_owned());
    }
    if !s.https {
        return;
    }
    ui.horizontal(|ui| {
        ui.label(tr("Certifikat"));
        egui::ComboBox::from_id_salt(("web_cert", id, i))
            .selected_text(tr(s.web_cert.label()))
            .width(90.0)
            .show_ui(ui, |ui| {
                for c in crate::model::WebCert::ALL {
                    ui.selectable_value(&mut s.web_cert, c, tr(c.label()));
                }
            });
    });
    if info.applied {
        let path = format!("{}/tls/info.txt", services::paths_of(node, s, i).dir);
        let key = format!("svc-cert:{id:?}:{i}");
        want(actions, key.clone(), vec!["cat".into(), path], 5_000);
        match info.reads.get(&key) {
            Some(o) if o.error.is_none() => {
                for line in o.text.lines() {
                    ui.weak(line.trim());
                }
            }
            Some(_) => {
                ui.weak(tr("Inget certifikat än. Bygg om nätet."));
            }
            None => {
                ui.weak(tr("Läser av..."));
            }
        }
    }
}

/// IPsec-sektionen: förhandsdelad nyckel och krypteringsförslag. Tomma fält
/// betyder en nyckel som skapas vid varje bygge och standardförslaget.
fn ipsec_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("IPsec (IKEv2)")).strong());
    let cert = s.ipsec_auth == IpsecAuth::Certificate;
    ui.weak(tr(
        "Tunneln byggs mot den IPsec-gateway som kabeln leder till. Gatewayernas adresser på \
         kabeln är ändpunkterna, och sidan med lägst id kopplar upp sig.",
    ));
    egui::Grid::new(("ipsec_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Inloggning"));
            egui::ComboBox::from_id_salt(("ipsec_auth", id, i))
                .selected_text(tr(s.ipsec_auth.label()))
                .show_ui(ui, |ui| {
                    for a in IpsecAuth::ALL {
                        ui.selectable_value(&mut s.ipsec_auth, a, tr(a.label()));
                    }
                });
            ui.end_row();
            if cert {
                ui.label(tr("Certifikat"));
                egui::ComboBox::from_id_salt(("ipsec_cert", id, i))
                    .selected_text(tr(s.ipsec_cert.label()))
                    .show_ui(ui, |ui| {
                        for c in IpsecCert::ALL {
                            ui.selectable_value(&mut s.ipsec_cert, c, tr(c.label()));
                        }
                    })
                    .response
                    .on_hover_text(tr(
                        "Ge gatewayn ett felaktigt certifikat för att se att den andra sidan nekar \
                         det och att ingen tunnel kommer upp.",
                    ));
                ui.end_row();
            } else {
                psk_row(ui, s);
            }
            ui.label(tr("Krypteringsförslag"));
            ui.add(
                egui::TextEdit::singleline(&mut s.ipsec_proposal)
                    .desired_width(150.0)
                    .hint_text(crate::ipsec::DEFAULT_PROPOSAL),
            )
            .on_hover_text(tr(
                "Gäller både IKE och ESP, t.ex. aes256-sha256-modp2048. Tomt = standardförslaget",
            ));
            ui.end_row();
        });
    if cert {
        ui.weak(tr(
            "Labbet får en egen CA och gatewayn en nyckel och ett certifikat för identiteten \
             enhet.natlabb när nätet byggs. Privata nycklar lämnar aldrig datorn.",
        ));
    }
}

/// Raden för den förhandsdelade nyckeln.
fn psk_row(ui: &mut egui::Ui, s: &mut Service) {
    ui.label(tr("Förhandsdelad nyckel"));
    ui.add(
        egui::TextEdit::singleline(&mut s.ipsec_psk)
            .desired_width(150.0)
            .password(true)
            .hint_text(tr("skapas vid bygget")),
    )
    .on_hover_text(tr(
        "8-64 tecken (bokstäver, siffror, punkt, understreck, bindestreck). Tomt = en \
         slumpmässig nyckel för varje bygge. Gäller nyckeln på gatewayn med lägst id.",
    ));
    ui.end_row();
}

/// Backends, algoritm och hälsokontroll för en lastbalanserare. Webbservrarna
/// i labbet kan läggas till som backends med ett klick, och liveinfon frågar
/// varje backend om den svarar genom hjälpprocessen.
#[allow(clippy::too_many_arguments)]
fn balancer_fields(
    ui: &mut egui::Ui,
    s: &mut Service,
    id: NodeId,
    i: usize,
    netns: Option<&str>,
    candidates: &[balance::Candidate],
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.add_space(4.0);
    egui::Grid::new(("bal_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Algoritm"));
            egui::ComboBox::from_id_salt(("bal_algo", id, i))
                .selected_text(tr(s.algorithm.label()))
                .show_ui(ui, |ui| {
                    for a in BalanceAlgorithm::ALL {
                        ui.selectable_value(&mut s.algorithm, a, tr(a.label()));
                    }
                });
            ui.end_row();

            ui.label(tr("Hälsokontroll"));
            ui.checkbox(&mut s.health_check, tr("Kontrollera att backendarna svarar"))
                .on_hover_text(tr(
                    "HAProxy skickar check till backendarna. Med kontrollen av slutar Nginx inte \
                     att skicka trafik dit efter ett fel.",
                ));
            ui.end_row();
        });

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Backends")).strong());
    ui.weak(tr(
        "Adressen och porten som lastbalanseraren skickar trafiken till. Port 0 betyder port 80.",
    ));
    let mut del = None;
    for (bi, b) in s.backends.iter_mut().enumerate() {
        let argv = balance::check_argv(netns, b);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut b.address)
                    .desired_width(140.0)
                    .hint_text("10.0.0.2"),
            );
            ui.add(egui::DragValue::new(&mut b.port).range(0..=65535))
                .on_hover_text(tr("0 = port 80"));
            if b.port == 0 {
                ui.weak(tr("(port 80)"));
            }
            if ui
                .small_button("×")
                .on_hover_text(tr("Ta bort backend"))
                .clicked()
            {
                del = Some(bi);
            }
            if info.applied {
                match argv {
                    Some(argv) => {
                        let key = format!("svc-be:{id:?}:{i}:{bi}");
                        want(actions, key.clone(), argv, 2_000);
                        match info.reads.get(&key) {
                            Some(o) if o.error.is_none() => {
                                ui.colored_label(Color32::from_rgb(80, 200, 110), tr("svarar"));
                            }
                            Some(_) => {
                                ui.colored_label(red(ui), tr("svarar inte"));
                            }
                            None => {
                                ui.weak(tr("Läser av..."));
                            }
                        }
                    }
                    None => {
                        ui.weak(tr("ingen giltig adress"));
                    }
                }
            }
        });
    }
    if let Some(bi) = del {
        s.backends.remove(bi);
    }
    if !info.applied && !s.backends.is_empty() {
        ui.weak(tr("Bygg nätet för att se om backendarna svarar."));
    }

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if !candidates.is_empty() {
            egui::ComboBox::from_id_salt(("bal_add", id, i))
                .selected_text(tr("Välj webbserver i labbet"))
                .width(210.0)
                .show_ui(ui, |ui| {
                    for c in candidates {
                        let label = format!("{} ({}:{})", c.name, c.address, c.port);
                        if ui.selectable_label(false, label).clicked() {
                            balance::add_backend(s, &c.address, c.port);
                        }
                    }
                });
        }
        if ui.button(tr("+ Egen backend")).clicked() {
            s.backends.push(Backend::default());
        }
    });
}

/// Zoner med poster, vidarebefordran och lyssnande adress för en DNS-tjänst.
fn dns_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Zoner")).strong());
    let mut del_zone = None;
    for (zi, z) in s.zones.iter_mut().enumerate() {
        ui.group(|ui| {
            egui::Grid::new(("zone_grid", id, i, zi))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Zon"));
                    ui.add(
                        egui::TextEdit::singleline(&mut z.name)
                            .desired_width(150.0)
                            .hint_text(tr("exempel.se")),
                    );
                    ui.end_row();
                    ui.label(tr("Namnserver"));
                    ui.add(
                        egui::TextEdit::singleline(&mut z.primary)
                            .desired_width(150.0)
                            .hint_text("ns1.exempel.se"),
                    )
                    .on_hover_text(tr("Tomt = ns1.<zonnamn>"));
                    ui.end_row();
                    ui.label(tr("E-post"));
                    ui.add(
                        egui::TextEdit::singleline(&mut z.email)
                            .desired_width(150.0)
                            .hint_text("admin@exempel.se"),
                    )
                    .on_hover_text(tr("Tomt = hostmaster.<zonnamn>"));
                    ui.end_row();
                });
            // Posterna i zonen.
            let mut del_record = None;
            egui::Grid::new(("record_grid", id, i, zi))
                .num_columns(5)
                .spacing([4.0, 3.0])
                .show(ui, |ui| {
                    for h in [tr("Typ"), tr("Namn"), tr("Värde"), tr("Prio")] {
                        ui.label(RichText::new(h).weak().small());
                    }
                    ui.end_row();
                    for (ri, r) in z.records.iter_mut().enumerate() {
                        egui::ComboBox::from_id_salt(("record_kind", id, i, zi, ri))
                            .selected_text(tr(r.kind.label()))
                            .width(64.0)
                            .show_ui(ui, |ui| {
                                for k in DnsRecordKind::ALL {
                                    ui.selectable_value(&mut r.kind, k, tr(k.label()));
                                }
                            });
                        ui.add(
                            egui::TextEdit::singleline(&mut r.name)
                                .desired_width(70.0)
                                .hint_text("www"),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut r.value)
                                .desired_width(78.0)
                                .hint_text("10.0.0.2"),
                        );
                        ui.add(egui::DragValue::new(&mut r.priority).range(0..=65535))
                            .on_hover_text(tr("Prioritet för MX. 0 = 10"));
                        if ui.small_button("×").on_hover_text(tr("Ta bort posten")).clicked() {
                            del_record = Some(ri);
                        }
                        ui.end_row();
                    }
                });
            if let Some(ri) = del_record {
                z.records.remove(ri);
            }
            ui.horizontal(|ui| {
                if ui.button(tr("+ Lägg till post")).clicked() {
                    z.records.push(DnsRecord::default());
                }
                if ui.small_button(tr("× Ta bort zonen")).clicked() {
                    del_zone = Some(zi);
                }
            });
        });
    }
    if let Some(zi) = del_zone {
        s.zones.remove(zi);
    }
    if ui.button(tr("+ Lägg till zon")).clicked() {
        s.zones.push(Zone::default());
    }

    // Vidarebefordran och lyssnande adress.
    egui::Grid::new(("dns_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Vidarebefordran"));
            let key = egui::Id::unique(("dns_fwd", id, i));
            if let Some(v) = buf_edit(
                ui,
                key,
                &s.forwarders,
                |a| a.join(", "),
                |t| Some(parse_addrs(t)),
                "1.1.1.1, 8.8.8.8",
                130.0,
            ) {
                s.forwarders = v;
            }
            ui.end_row();
            ui.label(tr("Lyssna"));
            ui.add(
                egui::TextEdit::singleline(&mut s.listen)
                    .desired_width(130.0)
                    .hint_text(tr("alla nodens adresser")),
            );
            ui.end_row();
            if s.engine == ServiceEngine::Bind9 {
                ui.label(tr("DNS64"));
                let mut on = !s.dns64.is_empty();
                if ui
                    .checkbox(&mut on, tr("för IPv6-datorer"))
                    .on_hover_text(tr("Namn med bara IPv4 får en IPv6-adress i NAT64-prefixet."))
                    .changed()
                {
                    s.dns64 = if on {
                        crate::nat64::DEFAULT_PREFIX.into()
                    } else {
                        String::new()
                    };
                }
                ui.end_row();
                if on {
                    ui.label(tr("Prefix"));
                    ui.add(egui::TextEdit::singleline(&mut s.dns64).desired_width(130.0));
                    ui.end_row();
                }
            }
        });

    // Det som inte är välformat lämnas bort när konfigurationen skrivs.
    for p in dns::problems(s) {
        ui.colored_label(yellow(ui), trl(&p));
    }
}

/// Ett förslag på pool i nätet för gränssnittet (t.ex. .100 till .150 i ett /24).
pub(super) fn suggest_pool(addr: &str) -> Option<(String, String, String)> {
    let (ip, p) = parse_v4(addr)?;
    if p >= 31 {
        return None;
    }
    let (net, bcast) = net_of(ip, p);
    let size = bcast - net - 1;
    let (s, e) = if size >= 160 {
        (net + 100, net + 150)
    } else {
        (net + 1 + size / 3, net + 1 + size * 2 / 3)
    };
    Some((
        Ipv4Addr::from(s).to_string(),
        Ipv4Addr::from(e).to_string(),
        ip.to_string(),
    ))
}

/// DHCP-server och relä för Pc och Router.
pub(super) fn dhcp_section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(kind) = topo.node(id).map(|n| n.kind) else {
        return;
    };
    if !matches!(kind, NodeKind::Pc | NodeKind::Router) {
        return;
    }
    let ifs = l3_ifaces(topo, id);
    let name = topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
    let Some(n) = topo.node_mut(id) else { return };

    heading(ui, tr("DHCP-server"));
    ui.weak(tr("Delar ut adresser till andra enheter, som routern hemma. Ge enheten en adress i nätet och välj gränssnittet."));
    let mut del = None;
    for (i, s) in n.ns.dhcp_servers.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(tr("Gränssnitt"));
                egui::ComboBox::from_id_salt(("dhcp_if", id, i))
                    .selected_text(if s.iface.is_empty() {
                        tr("välj…")
                    } else {
                        &s.iface
                    })
                    .show_ui(ui, |ui| {
                        for (nm, _) in &ifs {
                            ui.selectable_value(&mut s.iface, nm.clone(), nm);
                        }
                    });
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Ta bort servern"))
                    .clicked()
                {
                    del = Some(i);
                }
            });
            let own_addr = ifs
                .iter()
                .find(|(nm, _)| *nm == s.iface)
                .and_then(|(_, a)| a.first().cloned());
            if s.iface.is_empty() {
                ui.weak(tr("Välj vilket gränssnitt servern lyssnar på."));
            } else if own_addr.is_none() {
                ui.colored_label(
                    yellow(ui),
                    trf(format!(
                        "{} har ingen adress än. Servern behöver en adress i samma nät som poolen.",
                        s.iface
                    )),
                );
            }
            egui::Grid::new(("dhcp_grid", id, i))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Pool, första"));
                    ui.add(
                        egui::TextEdit::singleline(&mut s.pool_start)
                            .desired_width(130.0)
                            .hint_text("192.168.10.100"),
                    );
                    ui.end_row();
                    ui.label(tr("Pool, sista"));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut s.pool_end)
                                .desired_width(130.0)
                                .hint_text("192.168.10.150"),
                        );
                        if ui
                            .button(tr("Föreslå"))
                            .on_hover_text(tr("Föreslår en pool i nätet: till exempel .100 till .150"))
                            .clicked()
                            && let Some((a, b, gw)) = own_addr.as_deref().and_then(suggest_pool)
                        {
                            s.pool_start = a;
                            s.pool_end = b;
                            if s.gateway.is_empty() {
                                s.gateway = gw;
                            }
                        }
                    });
                    ui.end_row();
                    ui.label(tr("Gateway"));
                    ui.add(
                        egui::TextEdit::singleline(&mut s.gateway)
                            .desired_width(130.0)
                            .hint_text(tr("standard: egen adress")),
                    )
                    .on_hover_text(tr("Routern klienterna skickar trafik till andra nät via"));
                    ui.end_row();
                    ui.label(tr("DNS"));
                    let key = egui::Id::unique(("dhcp_dns", id, i));
                    if let Some(v) = buf_edit(
                        ui,
                        key,
                        &s.dns,
                        |a| a.join(", "),
                        |t| Some(parse_addrs(t)),
                        "1.1.1.1, 8.8.8.8",
                        130.0,
                    ) {
                        s.dns = v;
                    }
                    ui.end_row();
                    ui.label(tr("Lånetid"));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::DragValue::new(&mut s.lease_secs)
                                .range(0..=864_000)
                                .suffix(" s"),
                        )
                        .on_hover_text(tr("0 = en timme"));
                        ui.weak(if s.lease_secs == 0 { tr("(en timme)") } else { "" });
                    });
                    ui.end_row();
                });
            pxe_fields(ui, s);
            if !s.pool_start.is_empty() || !s.pool_end.is_empty() {
                match dhcp::pool_size(s) {
                    Ok(n) => {
                        ui.weak(trf(format!("Poolen rymmer {n} adresser.")));
                    }
                    Err(e) => {
                        ui.colored_label(red(ui), format!("{e:#}"));
                    }
                }
            }
        });
    }
    if let Some(i) = del {
        n.ns.dhcp_servers.remove(i);
    }
    if ui.button(tr("+ Lägg till DHCP-server")).clicked() {
        let first = ifs.iter().find(|(_, a)| !a.is_empty()).or(ifs.first());
        let mut s = DhcpServer {
            iface: first.map(|(n, _)| n.clone()).unwrap_or_default(),
            ..Default::default()
        };
        if let Some((a, b, gw)) = first.and_then(|(_, a)| a.first()).and_then(|a| suggest_pool(a)) {
            s.pool_start = a;
            s.pool_end = b;
            s.gateway = gw;
        }
        n.ns.dhcp_servers.push(s);
    }

    // Relä.
    heading(ui, tr("DHCP-relä"));
    ui.weak(tr(
        "Skickar vidare DHCP-frågor till en server i ett annat nät (som ip helper-address i Cisco).",
    ));
    let mut on = n.ns.dhcp_relay.is_some();
    if ui.checkbox(&mut on, tr("Använd relä")).changed() {
        n.ns.dhcp_relay = on.then(DhcpRelay::default);
    }
    if let Some(r) = &mut n.ns.dhcp_relay {
        ui.label(tr("Gränssnitt där klienterna finns"));
        ui.horizontal_wrapped(|ui| {
            for (nm, _) in &ifs {
                let mut sel = r.ifaces.contains(nm);
                if ui.checkbox(&mut sel, nm).changed() {
                    if sel {
                        r.ifaces.push(nm.clone());
                    } else {
                        r.ifaces.retain(|x| x != nm);
                    }
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(tr("Serverns adress"));
            ui.add(
                egui::TextEdit::singleline(&mut r.server)
                    .desired_width(120.0)
                    .hint_text("10.0.0.2"),
            );
        });
    }

    if kind == NodeKind::Router {
        ra_section(ui, n, id, &name, &ifs, info, actions);
        let names: Vec<String> = ifs.iter().map(|i| i.0.clone()).collect();
        super::pd_ui::settings(ui, n, id, &names);
    }

    // Live: lån och logg.
    let serving = !n.ns.dhcp_servers.is_empty();
    if serving {
        let (_, leasefile, logfile) = dhcp::server_paths(&name);
        egui::CollapsingHeader::new(RichText::new(tr("Aktiva lån")).strong())
            .id_salt(("leases", id))
            .show(ui, |ui| {
                if !info.applied {
                    ui.weak(tr(
                        "Nätet är inte byggt. Bygg det så börjar servern dela ut adresser.",
                    ));
                    return;
                }
                let key = format!("leases:{id:?}");
                want(actions, key.clone(), vec!["cat".into(), leasefile.clone()], 2000);
                match info.reads.get(&key) {
                    Some(o) if o.error.is_none() => {
                        let leases = dhcp::parse_leases(&o.text);
                        if leases.is_empty() {
                            ui.weak(tr(
                                "Inga lån än. En klient får ett lån när den frågar efter en adress.",
                            ));
                        } else {
                            table(
                                ui,
                                ("lease_g", id),
                                &[tr("IP"), tr("MAC"), tr("Namn"), tr("Går ut")],
                                leases
                                    .iter()
                                    .map(|l| {
                                        vec![
                                            mono(&l.ip),
                                            mono(&l.mac),
                                            RichText::new(if l.hostname.is_empty() {
                                                "-"
                                            } else {
                                                &l.hostname
                                            }),
                                            RichText::new(lease_left(l.expires)).weak(),
                                        ]
                                    })
                                    .collect(),
                            );
                        }
                    }
                    Some(_) => {
                        ui.weak(tr("Inga lån än (lånefilen finns inte)."));
                    }
                    None => {
                        ui.spinner();
                    }
                }
            });
        egui::CollapsingHeader::new(RichText::new(tr("DHCP-logg")).strong())
            .id_salt(("dhcplog", id))
            .show(ui, |ui| {
                if !info.applied {
                    ui.weak(tr("Nätet är inte byggt."));
                    return;
                }
                let key = format!("dhcplog:{id:?}");
                want(
                    actions,
                    key.clone(),
                    vec!["tail".into(), "-n".into(), "300".into(), logfile.clone()],
                    2000,
                );
                match info.reads.get(&key) {
                    Some(o) if o.error.is_none() => {
                        let mut ev = dhcp::parse_log(&o.text);
                        ev.reverse();
                        if ev.is_empty() {
                            ui.weak(tr(
                                "Inget har hänt än. DHCP går i fyra steg: Discover, Offer, Request, Ack.",
                            ));
                        }
                        egui::ScrollArea::vertical()
                            .max_height(220.0)
                            .id_salt(("dhcplog_s", id))
                            .show(ui, |ui| {
                                for e in ev.iter().take(60) {
                                    let bad =
                                        matches!(e.kind, dhcp::EventKind::NoAddress | dhcp::EventKind::Nak);
                                    let step = format!("{:?}", e.kind);
                                    let line =
                                        format!("{} {} {} {}", e.time, step.to_uppercase(), e.mac, e.ip);
                                    let rt = mono(line.trim().to_string());
                                    ui.label(if bad { rt.color(red(ui)) } else { rt });
                                    let ex = RichText::new(tr(e.kind.explain())).small();
                                    ui.label(if bad { ex.color(red(ui)) } else { ex.weak() });
                                }
                            });
                    }
                    Some(_) => {
                        ui.weak(tr("Ingen logg än."));
                    }
                    None => {
                        ui.spinner();
                    }
                }
            });
    }
}

/// Router advertisements och DHCPv6 på en router.
fn ra_section(
    ui: &mut egui::Ui,
    n: &mut crate::model::Node,
    id: NodeId,
    name: &str,
    ifs: &[(String, Vec<String>)],
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    heading(ui, tr("IPv6: annonser och DHCPv6"));
    ui.weak(tr("Routern skickar router advertisements, så att datorerna i nätet får adress och standardgateway. Gränssnittet måste ha en IPv6-adress med /64."));
    let mut del = None;
    for (i, s) in n.ns.ra.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(tr("Gränssnitt"));
                egui::ComboBox::from_id_salt(("ra_if", id, i))
                    .selected_text(if s.iface.is_empty() {
                        tr("välj…")
                    } else {
                        &s.iface
                    })
                    .show_ui(ui, |ui| {
                        for (nm, _) in ifs {
                            ui.selectable_value(&mut s.iface, nm.clone(), nm);
                        }
                    });
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Sluta annonsera"))
                    .clicked()
                {
                    del = Some(i);
                }
            });
            ui.horizontal(|ui| {
                ui.selectable_value(&mut s.dhcp6, false, tr("SLAAC"));
                ui.selectable_value(&mut s.dhcp6, true, tr("DHCPv6"));
            });
            egui::Grid::new(("ra_grid", id, i))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    if s.dhcp6 {
                        for (label, value, hint) in [
                            (tr("Pool, första"), &mut s.pool_start, "fd00:10::100"),
                            (tr("Pool, sista"), &mut s.pool_end, "fd00:10::1ff"),
                        ] {
                            ui.label(label);
                            ui.add(
                                egui::TextEdit::singleline(value)
                                    .desired_width(190.0)
                                    .hint_text(trl(hint).into_owned()),
                            );
                            ui.end_row();
                        }
                    }
                    ui.label(tr("DNS"));
                    let key = egui::Id::unique(("ra_dns", id, i));
                    if let Some(v) = buf_edit(
                        ui,
                        key,
                        &s.dns,
                        |a| a.join(", "),
                        |t| Some(parse_addrs(t)),
                        "fd00:10::53",
                        190.0,
                    ) {
                        s.dns = v;
                    }
                    ui.end_row();
                });
        });
    }
    if let Some(i) = del {
        n.ns.ra.remove(i);
    }
    if ui.button(tr("+ Annonsera på ett gränssnitt")).clicked() {
        let first = ifs
            .iter()
            .find(|(_, a)| a.iter().any(|a| a.contains(':')))
            .or(ifs.first());
        n.ns.ra.push(crate::model::RaServer {
            iface: first.map(|(n, _)| n.clone()).unwrap_or_default(),
            ..Default::default()
        });
        n.ns.disable_ipv6 = false;
    }
    if n.ns.ra.iter().any(|s| s.dhcp6) {
        let (_, leasefile, _) = dhcp::ra_paths(name);
        egui::CollapsingHeader::new(RichText::new(tr("Utdelade IPv6-adresser")).strong())
            .id_salt(("leases6", id))
            .show(ui, |ui| {
                if !info.applied {
                    ui.weak(tr("Nätet är inte byggt."));
                    return;
                }
                let key = format!("leases6:{id:?}");
                want(actions, key.clone(), vec!["cat".into(), leasefile.clone()], 2000);
                match info.reads.get(&key) {
                    Some(o) if o.error.is_none() => {
                        let leases = dhcp::parse_leases6(&o.text);
                        if leases.is_empty() {
                            ui.weak(tr("Inga adresser utdelade än."));
                        } else {
                            table(
                                ui,
                                ("lease6_g", id),
                                &[tr("Adress"), tr("Namn"), tr("Går ut")],
                                leases
                                    .iter()
                                    .map(|l| {
                                        vec![
                                            mono(&l.ip),
                                            RichText::new(if l.hostname.is_empty() {
                                                "-"
                                            } else {
                                                &l.hostname
                                            }),
                                            RichText::new(lease_left(l.expires)).weak(),
                                        ]
                                    })
                                    .collect(),
                            );
                        }
                    }
                    Some(_) => {
                        ui.weak(tr("Inga adresser än (lånefilen finns inte)."));
                    }
                    None => {
                        ui.spinner();
                    }
                }
            });
    }
    if n.ns.ra.iter().any(|s| !s.dhcp6) {
        ui.weak(tr("Med SLAAC väljer datorerna själva sina adresser. De syns under respektive dator och i routerns grannlista."));
    }
}

/// Tiden i sekunder sedan Unix-epoken.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn lease_left(expires: u64) -> String {
    if expires == 0 {
        return tr("aldrig").into();
    }
    let now = now_secs();
    match expires.checked_sub(now) {
        Some(s) if s >= 3600 => trf(format!("om {} h {} min", s / 3600, (s % 3600) / 60)),
        Some(s) if s >= 60 => trf(format!("om {} min", s / 60)),
        Some(s) => trf(format!("om {s} s")),
        None => tr("utgånget").into(),
    }
}

/// Containerns inställningar (motor, avbild, kommando, namn) och, när nätet är byggt, läget.
pub(super) fn container_section(
    ui: &mut egui::Ui,
    n: &mut crate::model::Node,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    use crate::container;
    use crate::model::Engine;

    heading(ui, tr("Container"));
    let existing = n.container.existing;
    egui::Grid::new(("ct_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Motor"));
            egui::ComboBox::from_id_salt(("ct_engine", id))
                .selected_text(tr(n.container.engine.label()))
                .show_ui(ui, |ui| {
                    for e in Engine::ALL {
                        ui.selectable_value(&mut n.container.engine, e, tr(e.label()));
                    }
                });
            ui.end_row();

            ui.label(tr("Avbild"));
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !existing,
                    egui::TextEdit::singleline(&mut n.container.image)
                        .desired_width(130.0)
                        .hint_text(if existing {
                            tr("följer containern")
                        } else {
                            "alpine:latest"
                        }),
                );
                ui.add_enabled_ui(!existing, |ui| {
                    egui::ComboBox::from_id_salt(("ct_catalog", id))
                        .selected_text(tr("Välj"))
                        .width(50.0)
                        .show_ui(ui, |ui| {
                            for (image, desc) in container::CATALOG {
                                if ui
                                    .selectable_label(false, format!("{image}  -  {desc}"))
                                    .clicked()
                                {
                                    n.container.image = (*image).to_string();
                                }
                            }
                        });
                });
            });
            ui.end_row();

            ui.label(tr("Kommando"));
            // Texten sparas i minnet så att ett mellanslag sist i fältet inte försvinner medan man skriver.
            let tid = ui.make_persistent_id(("ct_cmd", id));
            let mut buf: String = ui
                .data_mut(|d| d.get_temp::<String>(tid))
                .filter(|b| {
                    b.split_whitespace()
                        .eq(n.container.command.iter().map(String::as_str))
                })
                .unwrap_or_else(|| n.container.command.join(" "));
            let r = ui.add_enabled(
                !existing,
                egui::TextEdit::singleline(&mut buf)
                    .desired_width(190.0)
                    .hint_text(tr("tomt = avbildens eget")),
            );
            if r.changed() {
                n.container.command = buf.split_whitespace().map(String::from).collect();
            }
            ui.data_mut(|d| d.insert_temp(tid, buf));
            ui.end_row();

            ui.label(tr("Containernamn"));
            ui.add(
                egui::TextEdit::singleline(&mut n.container.name)
                    .desired_width(190.0)
                    .hint_text(tr("tomt = nodens namn")),
            );
            ui.end_row();
        });
    ui.checkbox(
        &mut n.container.existing,
        tr("Befintlig container (kopplas bara in, tas aldrig bort)"),
    )
    .on_hover_text(tr(
        "Containern finns redan hos Docker/Podman. Nätlabb startar och tar aldrig bort den.",
    ));
    if !existing && n.container.image.trim().is_empty() {
        ui.colored_label(red(ui), tr("Ange en avbild, t.ex. alpine:latest."));
    }
    ui.weak(tr(
        "Containern startas med --network none och kopplas in i labbets namnrymd när du bygger.",
    ));

    // Läget hos motorn.
    let engine = n.container.engine;
    let name = n.container_name().to_string();
    let key = format!("ct-ps:{}", engine.program());
    if info.applied {
        want(actions, key.clone(), container::ps_argv(engine), 3000);
    }
    ui.add_space(6.0);
    ui.label(RichText::new(tr("Läge")).strong());
    let state = if !info.applied {
        None
    } else {
        info.reads.get(&key).map(|o| match &o.error {
            Some(e) => Err(e.clone()),
            None => Ok(container::parse_ps(engine, &o.text)),
        })
    };
    let mut running = false;
    match &state {
        None if !info.applied => {
            ui.weak(tr("Bygg nätet för att se containerns läge."));
        }
        None => {
            ui.weak(tr("Läser av..."));
        }
        Some(Err(e)) => {
            ui.colored_label(red(ui), trf(format!("{} svarar inte: {e}", tr(engine.label()))));
        }
        Some(Ok(list)) => match list.iter().find(|c| c.name == name) {
            Some(c) => {
                running = c.running();
                let (txt, col) = if running {
                    (tr("körs"), Color32::from_rgb(80, 200, 110))
                } else {
                    (c.state.as_str(), yellow(ui))
                };
                ui.horizontal(|ui| {
                    ui.colored_label(col, txt);
                    ui.weak(format!("({}, {})", c.image, c.id));
                });
            }
            None => {
                ui.weak(tr("Containern finns inte hos motorn just nu."));
            }
        },
    }
    ui.horizontal_wrapped(|ui| {
        let on = info.applied;
        if ui
            .add_enabled(on && !running, egui::Button::new(tr("Starta")))
            .on_hover_text(tr("Startar containern (docker/podman start)"))
            .clicked()
        {
            actions.push(InspectorAction::ContainerStart(id));
        }
        if ui
            .add_enabled(on && running, egui::Button::new(tr("Stoppa")))
            .on_hover_text(tr("Stoppar containern (docker/podman stop)"))
            .clicked()
        {
            actions.push(InspectorAction::ContainerStop(id));
        }
        if ui
            .add_enabled(on, egui::Button::new(tr("Loggar")))
            .on_hover_text(tr("Visar de senaste 200 raderna ur containerns logg"))
            .clicked()
        {
            actions.push(InspectorAction::ContainerLogs(id));
        }
        if ui
            .add_enabled(on, egui::Button::new(tr("Konsol")))
            .on_hover_text(tr("Öppnar ett skal i containern i ett terminalfönster"))
            .clicked()
        {
            actions.push(InspectorAction::ContainerConsole(id));
        }
        if ui.button(tr("Containrar...")).clicked() {
            actions.push(InspectorAction::ContainerWindow);
        }
    });
}

/// MACsec på kabelns ändar just nu, i ett byggt nät.
pub(super) fn macsec_status(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: LinkId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(l) = topo.link(id) else { return };
    let ends = crate::macsec::ends(topo, l);
    if !info.applied || ends.is_empty() {
        return;
    }
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Läge just nu")).italics());
    for e in ends {
        let key = format!("macsec:{}", e.dir);
        want(
            actions,
            key.clone(),
            crate::macsec::show_argv(e.ns.as_deref(), &e.dir, &e.under, &e.dev),
            3_000,
        );
        let name = topo.node(e.node).map_or("?", |n| n.name.as_str());
        let (state, counters) = match info.reads.get(&key) {
            None => (tr("läser ...").to_string(), None),
            Some(o) if o.error.is_some() => (tr("gick inte att läsa").to_string(), None),
            Some(o) => {
                let s = crate::macsec::parse_status(&o.text);
                let state = if s.secured {
                    tr("säker kanal")
                } else {
                    tr("ingen säker kanal")
                };
                let counters = format!(
                    "{} skyddade, {} godkända, {} kastade",
                    s.out_protected, s.in_ok, s.in_dropped
                );
                (state.to_string(), Some(counters))
            }
        };
        ui.weak(format!("{name} {}: {state}", e.dev));
        if let Some(c) = counters {
            ui.weak(trf(c));
        }
        let tip = tr("Öppnar Wireshark på veth-änden, där ramarna är krypterade.");
        if ui
            .button(trf(format!("Visa kabeln från {name}")))
            .on_hover_text(tip)
            .clicked()
        {
            actions.push(InspectorAction::CaptureCable {
                link: id,
                node: e.node,
            });
        }
    }
}
