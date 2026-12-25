//! Dynamisk routing (OSPF, BGP och RIP) i egenskapspanelen: inställningarna
//! och det byggda nätets grannar, sessioner och rutter.

use super::*;
use crate::bgppol::{Action, PrefixMatch, Rule};
use crate::frr::{self, BgpNeighbor, OspfIface, RipIface, Routing};
use crate::inspect;
use crate::model::Node;

/// Sektionerna för en nod. `ifaces` är nodens gränssnitt och `defaults` det
/// protokollen får när de slås på.
pub(super) fn settings(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    ifaces: &[String],
    defaults: &Routing,
    router_id: Option<std::net::Ipv4Addr>,
    vrf_ifaces: &[(String, String)],
) {
    let router = n.kind == NodeKind::Router;
    if !n.creates_netns() || !(router || n.ns.forwarding || !n.ns.routing.is_empty()) {
        return;
    }
    heading(ui, "Dynamisk routing");
    let mut on = [
        n.ns.routing.ospf.is_some(),
        n.ns.routing.bgp.is_some(),
        n.ns.routing.rip.is_some(),
        n.ns.routing.isis.is_some(),
        n.ns.routing.evpn.is_some(),
        n.ns.routing.pim.is_some(),
        n.ns.routing.mpls.is_some(),
    ];
    ui.horizontal_wrapped(|ui| {
        if ui
            .checkbox(&mut on[0], "OSPF")
            .on_hover_text("Routrarna lär sig varandras nät med FRR (zebra och ospfd, och ospf6d för IPv6).")
            .changed()
        {
            n.ns.forwarding |= on[0];
            n.ns.routing.ospf = defaults.ospf.clone().filter(|_| on[0]);
        }
        if ui
            .checkbox(&mut on[1], "BGP")
            .on_hover_text("Utbyter nät med utvalda grannar, mellan eller inom autonoma system (bgpd). IPv4 och IPv6 har var sina grannar.")
            .changed()
        {
            n.ns.forwarding |= on[1];
            n.ns.routing.bgp = defaults.bgp.clone().filter(|_| on[1]);
        }
        if ui
            .checkbox(&mut on[2], "RIP")
            .on_hover_text("Det enklaste protokollet, räknar antalet routrar (RIP version 2 i ripd, RIPng för IPv6 i ripngd).")
            .changed()
        {
            n.ns.forwarding |= on[2];
            n.ns.routing.rip = defaults.rip.clone().filter(|_| on[2]);
        }
        if ui
            .checkbox(&mut on[3], "IS-IS")
            .on_hover_text("Länktillståndsprotokoll med areor och två nivåer (isisd), för IPv4 och IPv6.")
            .changed()
        {
            n.ns.forwarding |= on[3];
            n.ns.routing.isis = defaults.isis.clone().filter(|_| on[3]);
        }
        if ui
            .checkbox(&mut on[4], "EVPN")
            .on_hover_text("L2-nät över VXLAN där BGP lär ut MAC-adresserna (leaf och spine).")
            .changed()
        {
            n.ns.forwarding |= on[4];
            n.ns.routing.evpn = defaults.evpn.clone().filter(|_| on[4]);
        }
        if ui
            .checkbox(&mut on[5], "PIM")
            .on_hover_text("Multicast mellan routrar med PIM-SM (pimd) och IGMP mot datorerna.")
            .changed()
        {
            n.ns.forwarding |= on[5];
            n.ns.routing.pim = defaults.pim.clone().filter(|_| on[5]);
        }
        if ui
            .checkbox(&mut on[6], "MPLS")
            .on_hover_text("Etiketter mellan routrar med LDP, och L3VPN: kunder skilda åt genom operatörens nät.")
            .changed()
        {
            n.ns.forwarding |= on[6];
            n.ns.routing.mpls = defaults.mpls.clone().filter(|_| on[6]);
        }
    });
    ospf_settings(ui, n, id, ifaces, router_id);
    bgp_settings(ui, n, id, router_id);
    rip_settings(ui, n, id, ifaces);
    super::isis_ui::settings(ui, n, id, ifaces);
    bfd_settings(ui, n, id);
    super::evpn_ui::settings(ui, n, id, ifaces);
    super::mpls_ui::settings(ui, n, id, ifaces);
    super::mcast_ui::pim_settings(ui, n, id, ifaces);
    vrf_settings(ui, n, id, defaults, vrf_ifaces);
}

/// OSPF och BGP i VRF:erna, en hopfälld del per VRF.
fn vrf_settings(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    defaults: &Routing,
    vrf_ifaces: &[(String, String)],
) {
    let names: Vec<String> = n.ns.vrfs.iter().map(|v| v.name.clone()).collect();
    for name in names {
        egui::CollapsingHeader::new(format!("Routing i VRF {name}"))
            .id_salt(("vrf_routing", id, &name))
            .show(ui, |ui| {
                let mut x = match n.ns.routing.vrfs.iter().position(|x| x.vrf == name) {
                    Some(i) => n.ns.routing.vrfs.remove(i),
                    None => crate::vrf::VrfRouting {
                        vrf: name.clone(),
                        ..Default::default()
                    },
                };
                // VRF:ens egna gränssnitt, det OSPF får när det slås på.
                let ifaces: Vec<String> = vrf_ifaces
                    .iter()
                    .filter(|x| x.1 == name)
                    .map(|x| x.0.clone())
                    .collect();
                let mut on = [x.ospf.is_some(), x.bgp.is_some()];
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut on[0], "OSPF").changed() {
                        n.ns.forwarding |= on[0];
                        x.ospf = on[0].then(|| crate::frr::Ospf {
                            ifaces: ifaces
                                .iter()
                                .map(|i| OspfIface {
                                    iface: i.clone(),
                                    ..OspfIface::default()
                                })
                                .collect(),
                            ..Default::default()
                        });
                    }
                    if ui.checkbox(&mut on[1], "BGP").changed() {
                        n.ns.forwarding |= on[1];
                        x.bgp = defaults.bgp.clone().filter(|_| on[1]);
                    }
                });
                // Samma fält som för den vanliga tabellen, så VRF:ens värden
                // byts in så länge.
                std::mem::swap(&mut n.ns.routing.ospf, &mut x.ospf);
                std::mem::swap(&mut n.ns.routing.bgp, &mut x.bgp);
                ui.push_id(&name, |ui| {
                    ospf_settings(ui, n, id, &ifaces, None);
                    bgp_settings(ui, n, id, None);
                });
                std::mem::swap(&mut n.ns.routing.ospf, &mut x.ospf);
                std::mem::swap(&mut n.ns.routing.bgp, &mut x.bgp);
                if x.ospf.is_some() || x.bgp.is_some() {
                    n.ns.routing.vrfs.push(x);
                }
            });
    }
    // Ordningen följer VRF-listan så att ritningen inte ändras av att visas.
    let order = |v: &str| n.ns.vrfs.iter().position(|x| x.name == v);
    n.ns.routing.vrfs.sort_by_key(|x| order(&x.vrf));
}

/// Nodens gränssnitt, och de i listan som inte längre finns.
fn with_listed(ifaces: &[String], listed: impl Iterator<Item = String>) -> Vec<String> {
    let mut names = ifaces.to_vec();
    for i in listed {
        if !names.contains(&i) {
            names.push(i);
        }
    }
    names
}

fn iface_label(ifaces: &[String], name: &String) -> String {
    if ifaces.contains(name) {
        name.clone()
    } else {
        format!("{name} (saknas)")
    }
}

fn ospf_settings(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    ifaces: &[String],
    router_id: Option<std::net::Ipv4Addr>,
) {
    let Some(o) = &mut n.ns.routing.ospf else {
        return;
    };
    ui.label(RichText::new("OSPF").strong());
    egui::Grid::new(("ospf_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label("Router-id");
            ui.add(
                egui::TextEdit::singleline(&mut o.router_id)
                    .desired_width(190.0)
                    .hint_text(id_hint(router_id)),
            );
            ui.end_row();
            ui.label("Hello-tid (s)");
            ui.add(auto(&mut o.hello, 16000, "10"))
                .on_hover_text("0 = standard (10 s). Dead-tiden blir fyra gånger så lång.");
            ui.end_row();
        });
    ui.checkbox(&mut o.default_originate, "Annonsera standardrutten")
        .on_hover_text("Grannarna får en standardrutt hit om noden själv har en.");

    let names = with_listed(ifaces, o.ifaces.iter().map(|i| i.iface.clone()));
    egui::Grid::new(("ospf_ifaces", id))
        .num_columns(5)
        .spacing([6.0, 4.0])
        .show(ui, |ui| {
            ui.weak("Gränssnitt");
            ui.weak("Area");
            ui.weak("Kostnad");
            ui.weak("Passivt");
            ui.weak("BFD");
            ui.end_row();
            for name in &names {
                let at = o.ifaces.iter().position(|i| &i.iface == name);
                let mut takes_part = at.is_some();
                if ui.checkbox(&mut takes_part, iface_label(ifaces, name)).changed() {
                    match at {
                        Some(i) => {
                            o.ifaces.remove(i);
                        }
                        None => o.ifaces.push(OspfIface {
                            iface: name.clone(),
                            ..OspfIface::default()
                        }),
                    }
                    ui.end_row();
                    continue;
                }
                if let Some(x) = at.map(|i| &mut o.ifaces[i]) {
                    ui.add(
                        egui::TextEdit::singleline(&mut x.area)
                            .desired_width(55.0)
                            .hint_text("0"),
                    );
                    ui.add(auto(&mut x.cost, 65535, "auto"))
                        .on_hover_text("Skriv 0 för att låta OSPF räkna ut den");
                    ui.checkbox(&mut x.passive, "")
                        .on_hover_text("Nätet annonseras, men inga grannar söks här.");
                    ui.checkbox(&mut x.bfd, "").on_hover_text(BFD_HINT);
                }
                ui.end_row();
            }
        });
}

const BFD_HINT: &str = "Upptäck på under en sekund att grannen inte går att nå. Båda ändar måste ha BFD.";

/// BFD-tiderna för routern, när något har BFD.
fn bfd_settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    if !crate::bfd::used(n) {
        return;
    }
    ui.add_space(6.0);
    ui.label(RichText::new("BFD").strong());
    let mut b = crate::bfd::profile(n);
    egui::Grid::new(("bfd_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label("Tid mellan paket (ms)");
            ui.add(auto(&mut b.interval, u32::from(crate::bfd::MAX_INTERVAL), "300"));
            ui.end_row();
            ui.label("Missade innan nere");
            ui.add(auto(&mut b.multiplier, 255, "3"));
            ui.end_row();
        });
    n.ns.routing.bfd = (b != crate::bfd::Bfd::default()).then_some(b);
    ui.weak(format!(
        "Ett avbrott märks efter ungefär {:.1} s.",
        b.detect_secs()
    ));
}

/// Ett talfält där 0 betyder standardvärdet och visas som `text`.
pub(super) fn auto<'a>(
    v: &'a mut impl egui::emath::Numeric,
    max: u32,
    text: &'static str,
) -> egui::DragValue<'a> {
    egui::DragValue::new(v)
        .range(0..=max)
        .custom_formatter(move |v, _| if v == 0.0 { text.into() } else { format!("{v:.0}") })
}

/// Texten i ett tomt router-id-fält.
fn id_hint(derived: Option<std::net::Ipv4Addr>) -> String {
    match derived {
        Some(a) => format!("automatiskt: {a}"),
        None => "automatiskt".into(),
    }
}

fn bgp_settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, router_id: Option<std::net::Ipv4Addr>) {
    let Some(b) = &mut n.ns.routing.bgp else {
        return;
    };
    ui.add_space(6.0);
    ui.label(RichText::new("BGP").strong());
    egui::Grid::new(("bgp_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label("Eget AS-nummer");
            ui.add(egui::DragValue::new(&mut b.asn).range(1..=u32::MAX - 1));
            ui.end_row();
            ui.label("Router-id");
            ui.add(
                egui::TextEdit::singleline(&mut b.router_id)
                    .desired_width(150.0)
                    .hint_text(id_hint(router_id)),
            );
            ui.end_row();
        });
    let mut del = None;
    if !b.neighbors.is_empty() {
        egui::Grid::new(("bgp_neighbors", id))
            .num_columns(5)
            .spacing([4.0, 4.0])
            .show(ui, |ui| {
                ui.weak("Grannens adress");
                ui.weak("Dess AS");
                ui.weak("Nästa hopp själv");
                ui.weak("BFD");
                ui.end_row();
                for (i, x) in b.neighbors.iter_mut().enumerate() {
                    ui.add(
                        egui::TextEdit::singleline(&mut x.address)
                            .desired_width(110.0)
                            .hint_text("10.0.0.2"),
                    )
                    .on_hover_text("IPv4- eller IPv6-adress. En granne bär bara sin egen adressfamilj.");
                    ui.add(egui::DragValue::new(&mut x.remote_as).range(1..=u32::MAX - 1));
                    ui.checkbox(&mut x.next_hop_self, "")
                        .on_hover_text("Den här noden blir nästa hopp. Behövs oftast mot iBGP-grannar.");
                    ui.checkbox(&mut x.bfd, "").on_hover_text(BFD_HINT);
                    if ui.small_button("×").on_hover_text("Ta bort grannen").clicked() {
                        del = Some(i);
                    }
                    ui.end_row();
                }
            });
    }
    if let Some(i) = del {
        b.neighbors.remove(i);
    }
    for (i, x) in b.neighbors.iter_mut().enumerate() {
        neighbor_policy(ui, id, i, x);
    }
    if ui.button("+ Lägg till granne").clicked() {
        b.neighbors.push(BgpNeighbor {
            remote_as: b.asn,
            ..BgpNeighbor::default()
        });
    }
    let mut del = None;
    for (i, net) in b.networks.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label("Annonsera");
            ui.add(
                egui::TextEdit::singleline(net)
                    .desired_width(130.0)
                    .hint_text("10.1.0.0/24"),
            )
            .on_hover_text("Nät i IPv4 eller IPv6 (fd00:1::/64).");
            if ui.small_button("×").on_hover_text("Ta bort nätet").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        b.networks.remove(i);
    }
    if ui.button("+ Lägg till nät").clicked() {
        b.networks.push(String::new());
    }
    ui.checkbox(&mut b.redistribute_connected, "Annonsera alla anslutna nät");
    ui.checkbox(&mut b.redistribute_ospf, "Annonsera rutterna från OSPF");
}

/// Lösenordet och reglerna för en granne.
fn neighbor_policy(ui: &mut egui::Ui, id: NodeId, index: usize, x: &mut BgpNeighbor) {
    let title = match x.address.trim() {
        "" => format!("Lösenord och regler för granne {}", index + 1),
        a => format!("Lösenord och regler för {a}"),
    };
    egui::CollapsingHeader::new(title)
        .id_salt(("bgp_policy", id, index))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Lösenord");
                ui.add(
                    egui::TextEdit::singleline(&mut x.password)
                        .password(true)
                        .desired_width(150.0)
                        .hint_text("inget"),
                )
                .on_hover_text("TCP MD5. Måste vara samma hos grannen. Inga mellanslag eller citattecken.");
            });
            ui.weak(
                "Har en lista regler nekas allt som ingen regel tillåter. Utan regler släpps allt igenom.",
            );
            rule_list(ui, (id, index, false), "Tas emot (in)", &mut x.rules_in);
            rule_list(ui, (id, index, true), "Skickas (ut)", &mut x.rules_out);
            for p in crate::bgppol::problems(x) {
                ui.colored_label(yellow(ui), p);
            }
        });
}

fn rule_list(ui: &mut egui::Ui, salt: (NodeId, usize, bool), title: &str, rules: &mut Vec<Rule>) {
    ui.label(RichText::new(title).strong());
    let mut del = None;
    let mut swap = None;
    let count = rules.len();
    for (i, r) in rules.iter_mut().enumerate() {
        ui.push_id((salt, i), |ui| {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.label(format!("{}.", i + 1));
                    ui.selectable_value(&mut r.action, Action::Permit, "Tillåt");
                    ui.selectable_value(&mut r.action, Action::Deny, "Neka");
                    if ui
                        .add_enabled(i > 0, egui::Button::new("Upp").small())
                        .on_hover_text("Flytta upp regeln")
                        .clicked()
                    {
                        swap = Some(i - 1);
                    }
                    if ui
                        .add_enabled(i + 1 < count, egui::Button::new("Ner").small())
                        .on_hover_text("Flytta ner regeln")
                        .clicked()
                    {
                        swap = Some(i);
                    }
                    if ui.small_button("×").on_hover_text("Ta bort regeln").clicked() {
                        del = Some(i);
                    }
                });
                rule_fields(ui, r);
            });
        });
    }
    if let Some(i) = swap {
        rules.swap(i, i + 1);
    }
    if let Some(i) = del {
        rules.remove(i);
    }
    ui.push_id((salt, "ny"), |ui| {
        if ui.button("+ Lägg till regel").clicked() {
            rules.push(Rule::default());
        }
    });
}

fn rule_fields(ui: &mut egui::Ui, r: &mut Rule) {
    let mut del = None;
    for (i, p) in r.prefixes.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut p.prefix)
                    .desired_width(78.0)
                    .hint_text("10.1.0.0/24"),
            );
            ui.label("ge");
            ui.add(egui::DragValue::new(&mut p.ge).range(0..=128))
                .on_hover_text("Minsta prefixlängden. 0 = ingen gräns.");
            ui.label("le");
            ui.add(egui::DragValue::new(&mut p.le).range(0..=128))
                .on_hover_text("Största prefixlängden. 0 = ingen gräns.");
            if ui.small_button("×").on_hover_text("Ta bort prefixet").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        r.prefixes.remove(i);
    }
    if ui
        .small_button("+ Prefix")
        .on_hover_text("Utan prefix gäller regeln alla nät.")
        .clicked()
    {
        r.prefixes.push(PrefixMatch::default());
    }
    ui.horizontal(|ui| {
        ui.label("Har community");
        ui.add(
            egui::TextEdit::singleline(&mut r.community)
                .desired_width(100.0)
                .hint_text("alla"),
        );
    });
    if r.action == Action::Deny {
        return;
    }
    for (label, value, start) in [
        ("Sätt local preference", &mut r.local_pref, 100),
        ("Sätt MED", &mut r.med, 0),
    ] {
        ui.horizontal(|ui| {
            let mut on = value.is_some();
            if ui.checkbox(&mut on, label).changed() {
                *value = on.then_some(start);
            }
            if let Some(v) = value {
                ui.add(egui::DragValue::new(v));
            }
        });
    }
    ui.horizontal(|ui| {
        ui.label("Förläng AS-vägen");
        ui.add(egui::DragValue::new(&mut r.prepend).range(0..=crate::bgppol::MAX_PREPEND))
            .on_hover_text("Så många gånger läggs det egna AS-numret till. 0 = inte alls.");
    });
    let mut del = None;
    for (i, c) in r.set_communities.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label("Sätt community");
            ui.add(
                egui::TextEdit::singleline(c)
                    .desired_width(100.0)
                    .hint_text("65001:100"),
            )
            .on_hover_text("AA:NN, no-export eller no-advertise.");
            if ui.small_button("×").on_hover_text("Ta bort communityn").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        r.set_communities.remove(i);
    }
    if ui.small_button("+ Community").clicked() {
        r.set_communities.push(String::new());
    }
    if !r.set_communities.is_empty() {
        ui.checkbox(&mut r.additive, "Behåll befintliga communities");
    }
}

fn rip_settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let Some(r) = &mut n.ns.routing.rip else {
        return;
    };
    ui.add_space(6.0);
    ui.label(RichText::new("RIP").strong());
    ui.horizontal(|ui| {
        ui.label("Uppdateringstid (s)");
        ui.add(auto(&mut r.update, 3600, "30"))
            .on_hover_text("0 = standard (30 s). En rutt förfaller efter sex gånger så lång tid.");
    });
    let names = with_listed(ifaces, r.ifaces.iter().map(|i| i.iface.clone()));
    egui::Grid::new(("rip_ifaces", id))
        .num_columns(2)
        .spacing([10.0, 4.0])
        .show(ui, |ui| {
            ui.weak("Gränssnitt");
            ui.weak("Passivt");
            ui.end_row();
            for name in &names {
                let at = r.ifaces.iter().position(|i| &i.iface == name);
                let mut takes_part = at.is_some();
                if ui.checkbox(&mut takes_part, iface_label(ifaces, name)).changed() {
                    match at {
                        Some(i) => {
                            r.ifaces.remove(i);
                        }
                        None => r.ifaces.push(RipIface {
                            iface: name.clone(),
                            passive: false,
                        }),
                    }
                    ui.end_row();
                    continue;
                }
                if let Some(i) = at {
                    ui.checkbox(&mut r.ifaces[i].passive, "")
                        .on_hover_text("Nätet annonseras, men inga uppdateringar skickas här.");
                }
                ui.end_row();
            }
        });
}

/// Grannar, sessioner och inlärda rutter i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    let Some(ns) = n.netns() else { return };
    type Show = fn(&mut egui::Ui, NodeId, &str);
    // (påslaget, namn, rubrik, demon, kommando, tabell)
    type Protocol = (bool, &'static str, &'static str, &'static str, Vec<String>, Show);
    let protocols: [Protocol; 10] = [
        (
            frr::runs(topo, n, "ldpd"),
            "MPLS",
            "MPLS: LDP-grannar, LFIB och VPN-rutter",
            "ldpd",
            crate::mpls::show_argv(&n.name),
            super::mpls_ui::live,
        ),
        (
            frr::runs(topo, n, "bfdd"),
            "BFD",
            "BFD-sessioner",
            "bfdd",
            crate::bfd::show_argv(&n.name),
            bfd_sessions,
        ),
        (
            frr::runs(topo, n, "pimd"),
            "PIM",
            "PIM: grannar, RP, grupper och rutter",
            "pimd",
            crate::pim::show_argv(&n.name),
            super::mcast_ui::pim_live,
        ),
        (
            crate::evpn::of(n).is_some(),
            "EVPN",
            "EVPN: VNI, VTEP och MAC-adresser",
            "zebra",
            crate::evpn::show_argv(&n.name),
            super::evpn_ui::live,
        ),
        (
            frr::runs(topo, n, "isisd"),
            "IS-IS",
            "IS-IS-grannar",
            "isisd",
            crate::isis::neighbors_argv(&n.name),
            super::isis_ui::neighbors,
        ),
        (
            frr::runs(topo, n, "ospfd"),
            "OSPF",
            "OSPF-grannar",
            "ospfd",
            frr::neighbors_argv_for(n),
            ospf_neighbors,
        ),
        (
            crate::vrf::bgp_instances(n).next().is_some(),
            "BGP",
            "BGP-sessioner",
            "bgpd",
            frr::bgp_summary_argv_for(n),
            // Visas av `bgp_peers`, se nedan.
            |_, _, _| {},
        ),
        (
            frr::runs(topo, n, "ripd"),
            "RIP",
            "RIP-grannar",
            "ripd",
            frr::rip_status_argv(&n.name),
            rip_sources,
        ),
        (
            frr::runs(topo, n, "ospf6d"),
            "OSPF",
            "OSPFv3-grannar (IPv6)",
            "ospf6d",
            frr::neighbors6_argv_for(n),
            ospf6_neighbors,
        ),
        (
            frr::runs(topo, n, "ripngd"),
            "RIPng",
            "RIPng-grannar (IPv6)",
            "ripngd",
            frr::ripng_status_argv(&n.name),
            ripng_sources,
        ),
    ];
    for (on, label, title, daemon, argv, show) in protocols {
        if !on {
            continue;
        }
        egui::CollapsingHeader::new(RichText::new(title).strong())
            .id_salt((title, id))
            .default_open(true)
            .show(ui, |ui| {
                if !info.applied {
                    ui.weak("Bygg nätet för att se grannarna och de inlärda rutterna.");
                    return;
                }
                let key = format!("{daemon}-state:{id:?}");
                let routes_key = format!("routing-routes:{id:?}");
                for (key, argv) in [
                    (key.clone(), argv),
                    (routes_key.clone(), inspect::routes_argv(Some(ns))),
                ] {
                    actions.push(InspectorAction::Read {
                        key,
                        argv,
                        every_ms: 2_000,
                    });
                }
                match info.reads.get(&key) {
                    // BGP-tabellen visar även ritningens lösenord och regler.
                    Some(o) if o.error.is_none() && daemon == "bgpd" => {
                        bgp_peers(ui, id, &o.text, n);
                    }
                    Some(o) if o.error.is_none() => show(ui, id, &o.text),
                    Some(_) => {
                        ui.colored_label(
                            yellow(ui),
                            format!("{daemon} svarar inte. Är paketet frr installerat?"),
                        );
                    }
                    None => {
                        ui.weak("Läser av...");
                    }
                }
                let Some(Ok(mut routes)) = info
                    .reads
                    .get(&routes_key)
                    .map(|o| inspect::parse_routes(&o.text))
                else {
                    return;
                };
                crate::vrf::label_routes(topo.node(id), &mut routes);
                ui.add_space(4.0);
                ui.label(RichText::new(format!("Rutter från {label}")).strong());
                // OSPF:s kärnrutter för båda familjerna heter `ospf`.
                let learned: Vec<_> = routes
                    .iter()
                    .filter(|r| {
                        r.source() == label && (label != "OSPF" || (daemon == "ospf6d") == is_v6(&r.dst))
                    })
                    .collect();
                if learned.is_empty() {
                    ui.weak("Inga än.");
                }
                for r in learned {
                    ui.label(RichText::new(format!("{} via {} på {}", r.dst, r.via, r.dev)).monospace());
                }
            });
    }
}

pub(super) fn table(ui: &mut egui::Ui, id: (&str, NodeId), head: &[&str], rows: Vec<Vec<String>>) {
    egui::Grid::new(id)
        .num_columns(head.len())
        .striped(true)
        .spacing([5.0, 4.0])
        .show(ui, |ui| {
            for h in head {
                ui.label(RichText::new(*h).strong());
            }
            ui.end_row();
            for row in rows {
                for cell in row {
                    ui.label(cell);
                }
                ui.end_row();
            }
        });
}

fn ospf_neighbors(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = frr::parse_neighbors(text);
    if list.is_empty() {
        ui.weak("Inga grannar än. Det kan ta upp till 40 sekunder med standardtiderna.");
        return;
    }
    let vrfs = list.iter().map(|x| x.vrf.clone()).collect();
    let rows = list
        .into_iter()
        .map(|x| vec![x.router_id, x.state, x.address, x.iface])
        .collect();
    vrf_table(
        ui,
        ("ospf_neighbors", id),
        &["Router-id", "Tillstånd", "Adress", "Gränssnitt"],
        rows,
        vrfs,
    );
}

fn is_v6(dst: &str) -> bool {
    dst.contains(':')
}

fn ospf6_neighbors(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = frr::parse_neighbors6(text);
    if list.is_empty() {
        ui.weak("Inga grannar än. Det kan ta upp till 40 sekunder med standardtiderna.");
        return;
    }
    let vrfs = list.iter().map(|x| x.vrf.clone()).collect();
    let rows = list
        .into_iter()
        .map(|x| vec![x.router_id, x.state, x.iface])
        .collect();
    vrf_table(
        ui,
        ("ospf6_neighbors", id),
        &["Router-id", "Tillstånd", "Gränssnitt"],
        rows,
        vrfs,
    );
}

fn ripng_sources(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = frr::parse_ripng_status(text);
    if list.is_empty() {
        ui.weak("Inga grannar än. Uppdateringarna kommer var 30:e sekund med standardtiden.");
        return;
    }
    let rows = list.into_iter().map(|x| vec![x.address, x.last_update]).collect();
    table(ui, ("ripng_sources", id), &["Adress", "Senast hörd"], rows);
}

/// Tabellen, med en VRF-kolumn när någon rad ligger i en VRF.
fn vrf_table(
    ui: &mut egui::Ui,
    id: (&str, NodeId),
    head: &[&str],
    mut rows: Vec<Vec<String>>,
    vrfs: Vec<String>,
) {
    let mut head = head.to_vec();
    if vrfs.iter().any(|v| !v.is_empty()) {
        head.push("VRF");
        for (row, v) in rows.iter_mut().zip(vrfs) {
            row.push(if v.is_empty() { "\u{2013}".into() } else { v });
        }
    }
    table(ui, id, &head, rows);
}

fn bgp_peers(ui: &mut egui::Ui, id: NodeId, text: &str, n: &Node) {
    let mut list = frr::parse_bgp_summary(text);
    for (vrf, _, b) in crate::vrf::instances(n) {
        if let Some(b) = b {
            frr::annotate_peers(&mut list, vrf, b);
        }
    }
    if list.is_empty() {
        ui.weak("Inga sessioner. Lägg till grannar.");
        return;
    }
    // Under tabellen, som annars blir bredare än panelen.
    let policy: Vec<String> = list
        .iter()
        .filter(|x| x.password || x.rules_in + x.rules_out > 0)
        .map(|x| {
            format!(
                "{}: {} lösenord, regler in {} och ut {}.",
                x.address,
                if x.password { "med" } else { "utan" },
                x.rules_in,
                x.rules_out
            )
        })
        .collect();
    let vrfs = list.iter().map(|x| x.vrf.clone()).collect();
    let rows = list
        .into_iter()
        .map(|x| {
            vec![
                x.address,
                x.remote_as.to_string(),
                x.state,
                x.uptime,
                x.prefixes.to_string(),
            ]
        })
        .collect();
    vrf_table(
        ui,
        ("bgp_peers", id),
        &["Granne", "AS", "Tillstånd", "Uppe", "Nät"],
        rows,
        vrfs,
    );
    for p in policy {
        ui.weak(p);
    }
    ui.weak("Established betyder att sessionen är uppe.");
}

fn bfd_sessions(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = crate::bfd::parse_show(text);
    if list.is_empty() {
        ui.weak("Inga sessioner än. De startar när grannen har blivit känd.");
        return;
    }
    let vrfs = list.iter().map(|x| x.vrf.clone()).collect();
    let reasons: Vec<String> = list
        .iter()
        .filter(|x| !x.reason.is_empty())
        .map(|x| format!("{}: senast nere för att {}.", x.peer, x.reason))
        .collect();
    let rows = list
        .into_iter()
        .map(|x| {
            let state = if x.up { "uppe" } else { "nere" };
            let since = if x.up {
                format!("{} s", x.uptime)
            } else {
                String::new()
            };
            vec![x.peer, x.iface, state.to_string(), since]
        })
        .collect();
    vrf_table(
        ui,
        ("bfd_sessions", id),
        &["Granne", "Gränssnitt", "Läge", "Uppe"],
        rows,
        vrfs,
    );
    for r in reasons {
        ui.weak(r);
    }
}

fn rip_sources(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = frr::parse_rip_status(text);
    if list.is_empty() {
        ui.weak("Inga grannar än. Uppdateringarna kommer var 30:e sekund med standardtiden.");
        return;
    }
    let rows = list.into_iter().map(|x| vec![x.address, x.last_update]).collect();
    table(ui, ("rip_sources", id), &["Adress", "Senast hörd"], rows);
}
