//! Krypterad DNS i egenskapspanelen (se `crate::kryptdns`).

use eframe::egui::{self, RichText};

use super::{InspectorAction, InspectorInfo};
use crate::i18n::{tr, trl};
use crate::kryptdns::{self, DnsPolicy, DnsVia};
use crate::model::{Node, NodeId, NodeKind, Service, ServiceEngine, WebCert};

/// En lista med en adress per rad.
fn addresses(ui: &mut egui::Ui, items: &mut Vec<String>, add: &str) {
    let mut del = None;
    for (i, x) in items.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(x)
                    .desired_width(110.0)
                    .hint_text("10.0.0.53"),
            );
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        items.remove(i);
    }
    if ui.small_button(add).clicked() {
        items.push(String::new());
    }
}

/// DNS-serverns val: kanariedomänen och, för Bind9, DoT och DoH.
pub(super) fn service_fields(ui: &mut egui::Ui, s: &mut Service, id: NodeId, i: usize) {
    let mut c = kryptdns::tls_of(s);
    let old = c.clone();
    ui.checkbox(&mut c.canary, tr("Be webbläsare avstå från DoH"))
        .on_hover_text(tr("Svarar att use-application-dns.net inte finns."));
    if s.engine == ServiceEngine::Bind9 {
        ui.checkbox(&mut c.dot, tr("DoT (port 853)"));
        ui.checkbox(&mut c.doh, tr("DoH (/dns-query)"));
        if c.doh {
            ui.horizontal(|ui| {
                ui.label(tr("DoH-port"));
                ui.add(egui::DragValue::new(&mut c.doh_port))
                    .on_hover_text(tr("0 = 443"));
            });
        }
    }
    if c != old {
        s.dns_tls = (c != Default::default()).then(|| Box::new(c));
    }
    if kryptdns::serves_tls(s) {
        ui.horizontal(|ui| {
            ui.label(tr("Certifikat"));
            egui::ComboBox::from_id_salt(("dns_cert", id, i))
                .selected_text(tr(s.web_cert.label()))
                .width(90.0)
                .show_ui(ui, |ui| {
                    for c in WebCert::ALL {
                        ui.selectable_value(&mut s.web_cert, c, tr(c.label()));
                    }
                });
        });
    }
}

/// Datorns namnservrar och hur de frågas, och routerns regler för DNS.
pub(super) fn node_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let id = n.id;
    egui::CollapsingHeader::new(tr("DNS-klient"))
        .id_salt(("dns_client", id))
        .default_open(!n.ns.dns_via.is_plain())
        .show(ui, |ui| {
            ui.label(tr("Namnservrar"));
            addresses(ui, &mut n.ns.nameservers, tr("+ Namnserver"));
            ui.horizontal(|ui| {
                ui.label(tr("Frågar med"));
                egui::ComboBox::from_id_salt(("dns_via", id))
                    .selected_text(tr(n.ns.dns_via.label()))
                    .width(90.0)
                    .show_ui(ui, |ui| {
                        for v in DnsVia::ALL {
                            ui.selectable_value(&mut n.ns.dns_via, v, tr(v.label()));
                        }
                    });
            });
            if !n.ns.dns_via.is_plain() {
                ui.weak(tr(
                    "En vidarebefordrare i datorn kontrollerar serverns certifikat mot labbets CA.",
                ));
            }
        });
    if n.kind != NodeKind::Router && n.ns.dns_policy.is_none() {
        return;
    }
    egui::CollapsingHeader::new(tr("DNS-regler"))
        .id_salt(("dns_policy", id))
        .default_open(n.ns.dns_policy.is_some())
        .show(ui, |ui| policy(ui, n, info, actions));
}

fn policy(ui: &mut egui::Ui, n: &mut Node, info: &InspectorInfo<'_>, actions: &mut Vec<InspectorAction>) {
    let mut p = n.ns.dns_policy.as_deref().cloned().unwrap_or_default();
    let old = p.clone();
    ui.label(tr("Egen DNS-server"));
    ui.add(
        egui::TextEdit::singleline(&mut p.server)
            .desired_width(145.0)
            .hint_text("10.0.0.53"),
    );
    ui.checkbox(&mut p.block, tr("Spärra krypterad DNS utåt"))
        .on_hover_text(tr("Port 853 och DoH till kända servrar, utom till den egna."));
    ui.checkbox(&mut p.redirect, tr("Styr om vanlig DNS hit"))
        .on_hover_text(tr("All DNS på port 53 genom routern går till den egna servern."));
    if p.block {
        ui.label(tr("Kända DoH-servrar"));
        ui.weak(tr("Inga angivna: alla i ritningen utom den egna."));
        addresses(ui, &mut p.doh_servers, tr("+ Adress"));
    }
    if p != old {
        n.ns.dns_policy = (p != DnsPolicy::default()).then(|| Box::new(p));
    }
    let Some(ns) = n.netns().filter(|_| info.applied && n.ns.dns_policy.is_some()) else {
        return;
    };
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Vem som har försökt")).strong());
    let key = format!("dnsp:{:?}", n.id);
    actions.push(InspectorAction::Read {
        key: key.clone(),
        argv: kryptdns::attempts_argv(ns),
        every_ms: 3_000,
    });
    match info.reads.get(&key) {
        Some(o) if o.error.is_some() => {
            ui.weak(tr("Bygg ändringen för att se försöken."));
        }
        Some(o) => {
            let attempts = kryptdns::parse_attempts(&o.text);
            if attempts.is_empty() {
                ui.weak(tr("Ingen har försökt än."));
            }
            for a in attempts {
                ui.label(trl(&a.line()).into_owned());
            }
        }
        None => {
            ui.spinner();
        }
    }
}
