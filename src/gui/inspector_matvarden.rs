//! Egenskapspanelen för mätvärdena: Mätvärden på en enhet, Prometheus
//! inställningar och Grafana.

use super::*;
use crate::i18n::{tr, trf};
use crate::matvarden::{PROBES_MAX, Probe, ProbeKind, PromSettings};
use crate::model::NodeKind;

pub(super) fn section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let has_server = !crate::matvarden::servers(topo).is_empty();
    let Some(n) = topo.node_mut(id) else { return };
    if n.netns().is_none() {
        return;
    }
    ui.add_space(6.0);
    let mut on = n.metrics.is_some();
    if ui
        .checkbox(&mut on, tr("Mätvärden"))
        .on_hover_text(tr("En exportör i enheten lämnar räknare till Prometheus."))
        .changed()
    {
        n.metrics = on.then(Default::default);
    }
    if let Some(m) = &mut n.metrics {
        if !has_server {
            ui.weak(tr("Ritningen har ingen Prometheus än."));
        }
        egui::CollapsingHeader::new(tr("Ping och HTTP härifrån"))
            .id_salt(("mat_probes", id))
            .default_open(!m.probes.is_empty())
            .show(ui, |ui| {
                let mut drop = None;
                for (i, p) in m.probes.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt(("mat_kind", id, i))
                            .width(52.0)
                            .selected_text(p.kind.name())
                            .show_ui(ui, |ui| {
                                for k in ProbeKind::ALL {
                                    ui.selectable_value(&mut p.kind, k, k.name());
                                }
                            });
                        ui.add(
                            egui::TextEdit::singleline(&mut p.target)
                                .desired_width(90.0)
                                .hint_text(tr("enhet eller IP")),
                        );
                        if ui.small_button(tr("x")).on_hover_text(tr("Ta bort")).clicked() {
                            drop = Some(i);
                        }
                    });
                }
                if let Some(i) = drop {
                    m.probes.remove(i);
                }
                if m.probes.len() < PROBES_MAX && ui.button(tr("Lägg till mål")).clicked() {
                    m.probes.push(Probe::default());
                }
            });
    }
    if n.kind == NodeKind::Container && n.container.grafana {
        ui.add_space(4.0);
        ui.label(RichText::new("Grafana").strong());
        ui.weak(trf(format!("Avbild {}", crate::matvarden::grafana::IMAGE)));
        ui.weak(tr("Alla får titta. Adminlösenordet slumpas vid bygget."));
        if info.applied {
            if ui.button(tr("Öppna Grafana")).clicked() {
                actions.push(InspectorAction::OpenGrafana);
            }
            if ui.button(tr("Kopiera lösenordet")).clicked() {
                actions.push(InspectorAction::GrafanaPassword(n.name.clone()));
            }
        }
    }
}

/// Fälten för tjänsten Prometheus.
pub(super) fn prom_fields(ui: &mut egui::Ui, s: &mut PromSettings, actions: &mut Vec<InspectorAction>) {
    let number = |ui: &mut egui::Ui, label: &str, v: &mut u16, max: u16, hover: &str| {
        ui.horizontal(|ui| {
            ui.label(label);
            ui.add(egui::DragValue::new(v).range(0..=max))
                .on_hover_text(hover);
        });
    };
    number(
        ui,
        tr("Hämtar var (s)"),
        &mut s.scrape_secs,
        60,
        tr("0 = 5 sekunder"),
    );
    number(
        ui,
        tr("Sparar (timmar)"),
        &mut s.retention_hours,
        720,
        tr("0 = 24 timmar"),
    );
    number(ui, tr("Högst (MB)"), &mut s.max_mb, 4096, tr("0 = 256 MB"));
    ui.label(RichText::new(tr("Larm")).strong());
    ui.checkbox(&mut s.alerts.device_down, tr("Enhet nere"));
    ui.checkbox(&mut s.alerts.link_down, tr("Länk nere"));
    ui.checkbox(&mut s.alerts.neighbour_down, tr("Routinggranne nere"));
    ui.horizontal(|ui| {
        ui.label(tr("Förlust över (%)"));
        ui.add(egui::DragValue::new(&mut s.alerts.loss_percent).range(0..=100))
            .on_hover_text(tr("0 = av"));
    });
    number(
        ui,
        tr("Svarstid över (ms)"),
        &mut s.alerts.latency_ms,
        10_000,
        tr("0 = av"),
    );
    number(
        ui,
        tr("Efter (s)"),
        &mut s.alerts.for_secs,
        600,
        tr("Så länge ska felet hålla i sig"),
    );
    if ui.button(tr("Öppna Mätvärden")).clicked() {
        actions.push(InspectorAction::OpenMetrics);
    }
}
