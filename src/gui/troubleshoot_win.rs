//! Fönstret "Felsök nätet": följ vägen mellan två enheter och sök fel i hela nätet.
//!
//! Fönstret kör ingenting själv. `show` returnerar `TroubleshootAction`;
//! appen kör `pathtrace::trace` / `pathtrace::troubleshoot` (och läser av nätet
//! om `live` är satt) och lämnar tillbaka svaret med `set_trace`,
//! `set_findings` eller `set_error`.

use crate::i18n::{tr, trf, trl};
use eframe::egui::{self, Align2, Color32, Pos2, RichText, Sense, Stroke, vec2};

use crate::control::Edit;
use crate::model::{NodeId, Topology};
use crate::pathtrace::{self, Certainty, Finding, Outcome, Trace};

/// Det fönstret ber appen göra.
#[derive(Clone, Debug, PartialEq)]
pub enum TroubleshootAction {
    /// Kör `pathtrace::trace(topo, from, &to, live_state)` och kalla sedan `set_trace`.
    /// `live`: läs av det byggda nätet först (om det är byggt).
    TracePath { from: NodeId, to: String, live: bool },
    /// Kör `pathtrace::troubleshoot(topo, live_state)` och kalla sedan `set_findings`.
    Troubleshoot { live: bool },
    /// Visa ändringarna för användaren och tillämpa dem först efter godkännande.
    /// Texten är förslaget i klartext.
    ApplyFix(Vec<Edit>, String),
    /// Ta med rapporten till AI-assistenten (den skickas först när användaren trycker).
    AskAi(String),
    /// Vägen som ska markeras i ritningen (`None` = ta bort markeringen).
    /// Skickas när resultatet ändras och när fönstret stängs.
    Highlight(Option<Trace>),
}

/// Vad fönstret visar just nu.
#[derive(Clone, Debug, PartialEq)]
enum Shown {
    Nothing,
    Path(Trace),
    Network(Vec<Finding>),
}

pub struct TroubleshootWindow {
    pub open: bool,
    from: Option<NodeId>,
    to: String,
    live: bool,
    shown: Shown,
    error: Option<String>,
    /// Väntar på svar från appen.
    busy: bool,
    /// Markeringen i ritningen ska skickas om vid nästa `show`.
    highlight_dirty: bool,
    /// Skickade vi en markering som inte tagits bort än?
    highlight_sent: bool,
    copied: bool,
}

impl Default for TroubleshootWindow {
    fn default() -> Self {
        TroubleshootWindow::new()
    }
}

/// Enheter som kan vara avsändare: allt som har en IP-stack (inte switchar och kort).
pub fn l3_nodes(topo: &Topology) -> Vec<(NodeId, String)> {
    topo.nodes
        .iter()
        .filter(|n| !n.kind.is_switch() && n.kind != crate::model::NodeKind::External)
        .map(|n| (n.id, n.name.clone()))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChipState {
    /// Paketet kom hit.
    Passed,
    /// Paketet stannar här.
    Stopped,
    /// Paketet nådde aldrig hit.
    NotReached,
}

/// Vägen som en rad chips: (namn, läge). Börjar vid källan; målet läggs till sist
/// (som nod eller adress) om det inte redan är med.
fn path_chips(topo: &Topology, t: &Trace) -> Vec<(String, ChipState)> {
    let name = |id: NodeId| {
        topo.node(id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| format!("#{id}"))
    };
    let stop = match &t.outcome {
        Outcome::Stopped { at } => Some(*at),
        Outcome::Reached => None,
    };
    let mut v: Vec<(String, ChipState)> = Vec::new();
    let mut stopped = false;
    let mut ids: Vec<NodeId> = t.hops.iter().map(|h| h.node).collect();
    if ids.first() != Some(&t.from) {
        ids.insert(0, t.from);
    }
    for id in ids {
        if stopped {
            break;
        }
        if Some(id) == stop {
            v.push((name(id), ChipState::Stopped));
            stopped = true;
        } else {
            v.push((name(id), ChipState::Passed));
        }
    }
    let last_is_target = t
        .to_node
        .is_some_and(|n| t.hops.last().is_some_and(|h| h.node == n));
    if !last_is_target {
        let label = t.to_node.map(name).unwrap_or_else(|| t.to_ip.clone());
        v.push((
            label,
            if stopped {
                ChipState::NotReached
            } else {
                ChipState::Passed
            },
        ));
    }
    v
}

fn mark_color(s: ChipState) -> Color32 {
    match s {
        ChipState::Passed => Color32::from_rgb(70, 190, 110),
        ChipState::Stopped => Color32::from_rgb(230, 80, 80),
        ChipState::NotReached => Color32::from_gray(110),
    }
}

/// Ritar en nod som chip med en färgad cirkel (grön = framme, röd = stannar, grå = nåddes aldrig).
fn node_chip(ui: &mut egui::Ui, text: &str, state: ChipState) {
    let c = mark_color(state);
    egui::Frame::new()
        .stroke(Stroke::new(1.5, c))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 4.5, c);
                if state == ChipState::Stopped {
                    let p = ui.painter();
                    let (a, s) = (r.center(), Stroke::new(1.3, Color32::WHITE));
                    p.line_segment([a + vec2(-2.2, -2.2), a + vec2(2.2, 2.2)], s);
                    p.line_segment([a + vec2(-2.2, 2.2), a + vec2(2.2, -2.2)], s);
                }
                ui.label(text);
            });
        });
}

fn arrow(ui: &mut egui::Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(22.0, 14.0), Sense::hover());
    let c: Pos2 = r.center();
    let s = Stroke::new(1.5, Color32::from_gray(150));
    let p = ui.painter();
    p.line_segment([c + vec2(-8.0, 0.0), c + vec2(8.0, 0.0)], s);
    p.line_segment([c + vec2(8.0, 0.0), c + vec2(4.0, -3.5)], s);
    p.line_segment([c + vec2(8.0, 0.0), c + vec2(4.0, 3.5)], s);
}

fn badge(ui: &mut egui::Ui, certainty: Certainty) {
    let (text, c) = match certainty {
        Certainty::Verified => (tr("VERIFIERAT"), Color32::from_rgb(40, 150, 90)),
        Certainty::Hypothesis => (tr("HYPOTES"), Color32::from_rgb(190, 140, 30)),
    };
    egui::Frame::new()
        .fill(c)
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().strong().color(Color32::WHITE));
        });
}

impl TroubleshootWindow {
    pub fn new() -> Self {
        TroubleshootWindow {
            open: false,
            from: None,
            to: String::new(),
            live: true,
            shown: Shown::Nothing,
            error: None,
            busy: false,
            highlight_dirty: false,
            highlight_sent: false,
            copied: false,
        }
    }

    /// Fyller i avsändaren och målet (t.ex. från ett högerklick i ritningen) och öppnar fönstret.
    pub fn open_with(&mut self, from: Option<NodeId>, to: &str) {
        self.open = true;
        if from.is_some() {
            self.from = from;
        }
        if !to.is_empty() {
            self.to = to.to_string();
        }
    }

    /// Svar på `TracePath`.
    pub fn set_trace(&mut self, trace: Trace) {
        self.busy = false;
        self.error = None;
        self.copied = false;
        self.shown = Shown::Path(trace);
        self.highlight_dirty = true;
    }

    /// Svar på `Troubleshoot`.
    pub fn set_findings(&mut self, findings: Vec<Finding>) {
        self.busy = false;
        self.error = None;
        self.copied = false;
        self.shown = Shown::Network(findings);
        self.highlight_dirty = true;
    }

    /// Svaret blev ett fel (t.ex. okänt mål).
    pub fn set_error(&mut self, message: String) {
        self.busy = false;
        self.error = Some(message);
    }

    /// Vägen som ska markeras i ritningen just nu (bara när fönstret är öppet).
    #[cfg(test)]
    pub fn highlight(&self) -> Option<&Trace> {
        match (&self.shown, self.open) {
            (Shown::Path(t), true) => Some(t),
            _ => None,
        }
    }

    /// Texten som "Kopiera rapporten" lägger i urklippet.
    fn report(&self, topo: &Topology) -> Option<String> {
        match &self.shown {
            Shown::Nothing => None,
            Shown::Path(t) => Some(pathtrace::report(topo, t)),
            Shown::Network(f) => Some(pathtrace::report_findings(topo, f)),
        }
    }

    /// Ritar fönstret om det är öppet. Anropas varje bildruta.
    pub fn show(&mut self, ctx: &egui::Context, topo: &Topology) -> Vec<TroubleshootAction> {
        let mut actions = Vec::new();
        if !self.open {
            if self.highlight_sent {
                self.highlight_sent = false;
                actions.push(TroubleshootAction::Highlight(None));
            }
            return actions;
        }
        let nodes = l3_nodes(topo);
        if self.from.is_none_or(|f| !nodes.iter().any(|(id, _)| *id == f)) {
            self.from = nodes.first().map(|(id, _)| *id);
        }
        let mut open = self.open;
        let mut want_trace = false;
        let mut want_all = false;
        let mut fix: Option<(Vec<Edit>, String)> = None;
        let mut copy = false;
        let mut ask = false;
        egui::Window::new(tr("Felsök nätet"))
            .open(&mut open)
            .collapsible(false)
            .default_width(560.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, true]).max_height(ctx.content_rect().height() - 120.0).show(
                    ui,
                    |ui| {
                        ui.label(tr("Välj var paketet startar och vart det ska. Nätlabb följer vägen och visar var och varför det stannar."));
                        ui.add_space(4.0);
                        egui::Grid::new("ts_pick").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                            ui.label(tr("Från:"));
                            let cur = self
                                .from
                                .and_then(|f| nodes.iter().find(|(id, _)| *id == f))
                                .map(|(_, n)| n.clone())
                                .unwrap_or_else(|| tr("(inga enheter)").into());
                            egui::ComboBox::from_id_salt("ts_from").selected_text(cur).show_ui(ui, |ui| {
                                for (id, name) in &nodes {
                                    ui.selectable_value(&mut self.from, Some(*id), name);
                                }
                            });
                            ui.end_row();
                            ui.label(tr("Till:"));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.to)
                                        .hint_text(tr("enhet eller IP-adress, t.ex. 10.0.2.10"))
                                        .desired_width(220.0),
                                )
                                .on_hover_text(tr(
                                    "Skriv trafiken efter målet, t.ex. server tcp/80, så prövas policyreglerna för den.",
                                ));
                                egui::ComboBox::from_id_salt("ts_to").selected_text(tr("Välj enhet")).show_ui(ui, |ui| {
                                    for (_, name) in &nodes {
                                        if ui.selectable_label(self.to == *name, name).clicked() {
                                            self.to = name.clone();
                                        }
                                    }
                                });
                            });
                            ui.end_row();
                        });
                        ui.checkbox(&mut self.live, tr("Läs av det byggda nätet (rekommenderas)"))
                            .on_hover_text(tr("Jämför ritningen med hur det byggda nätet faktiskt ser ut. Utan bockning bedöms bara ritningen."));
                        ui.horizontal(|ui| {
                            let can = self.from.is_some() && !self.to.trim().is_empty() && !self.busy;
                            if ui.add_enabled(can, egui::Button::new(tr("Följ vägen"))).clicked() {
                                want_trace = true;
                            }
                            if ui.add_enabled(!self.busy, egui::Button::new(tr("Sök fel i hela nätet"))).clicked() {
                                want_all = true;
                            }
                            if self.busy {
                                ui.spinner();
                            }
                        });
                        if let Some(e) = &self.error {
                            ui.colored_label(Color32::from_rgb(235, 90, 90), trl(e));
                        }
                        ui.separator();
                        self.ui_result(ui, topo, &mut fix, &mut copy, &mut ask);
                    },
                );
            });
        self.open = open;

        if ask && let Some(r) = self.report(topo) {
            actions.push(TroubleshootAction::AskAi(trf(format!(
                "Felsökningen i Nätlabb gav det här. Förklara och föreslå hur det rättas.\n{r}"
            ))));
        }
        if copy && let Some(r) = self.report(topo) {
            ctx.copy_text(trl(&r).into_owned());
            self.copied = true;
        }
        if want_trace && let Some(from) = self.from {
            self.busy = true;
            actions.push(TroubleshootAction::TracePath {
                from,
                to: self.to.trim().to_string(),
                live: self.live,
            });
        }
        if want_all {
            self.busy = true;
            actions.push(TroubleshootAction::Troubleshoot { live: self.live });
        }
        if let Some((edits, text)) = fix {
            actions.push(TroubleshootAction::ApplyFix(edits, text));
        }
        if self.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if !self.open {
            self.highlight_sent = false;
            actions.push(TroubleshootAction::Highlight(None));
        } else if self.highlight_dirty {
            self.highlight_dirty = false;
            match &self.shown {
                Shown::Path(t) => {
                    self.highlight_sent = true;
                    actions.push(TroubleshootAction::Highlight(Some(t.clone())));
                }
                _ if self.highlight_sent => {
                    self.highlight_sent = false;
                    actions.push(TroubleshootAction::Highlight(None));
                }
                _ => {}
            }
        }
        actions
    }

    fn ui_result(
        &mut self,
        ui: &mut egui::Ui,
        topo: &Topology,
        fix: &mut Option<(Vec<Edit>, String)>,
        copy: &mut bool,
        ask: &mut bool,
    ) {
        match &self.shown {
            Shown::Nothing => {
                ui.label(
                    RichText::new(tr(
                        "Inget resultat än. Tryck på Följ vägen eller Sök fel i hela nätet.",
                    ))
                    .weak(),
                );
            }
            Shown::Path(t) => {
                ui.horizontal_wrapped(|ui| {
                    let chips = path_chips(topo, t);
                    for (i, (name, st)) in chips.iter().enumerate() {
                        if i > 0 {
                            arrow(ui);
                        }
                        node_chip(ui, name, *st);
                    }
                });
                ui.add_space(4.0);
                match &t.outcome {
                    Outcome::Reached => {
                        ui.colored_label(
                            Color32::from_rgb(70, 190, 110),
                            tr("Paketet kommer fram, och svaret hittar tillbaka."),
                        );
                    }
                    Outcome::Stopped { at } => {
                        let n = topo.node(*at).map(|n| n.name.as_str()).unwrap_or("?");
                        ui.colored_label(
                            Color32::from_rgb(230, 80, 80),
                            trf(format!("Paketet stannar vid {n}.")),
                        );
                    }
                }
                ui.label(
                    RichText::new(if t.live {
                        tr("Jämfört med det byggda nätet.")
                    } else {
                        tr("Bara ritningen bedömdes (nätet lästes inte av).")
                    })
                    .weak()
                    .small(),
                );
                if t.hops.iter().any(|h| !h.note.is_empty()) {
                    egui::CollapsingHeader::new(tr("Steg för steg"))
                        .default_open(false)
                        .show(ui, |ui| {
                            for h in &t.hops {
                                let n = topo.node(h.node).map(|n| n.name.as_str()).unwrap_or("?");
                                ui.label(format!("{n}: {}", trl(&h.note)));
                            }
                        });
                }
                ui.add_space(4.0);
                findings_ui(ui, &t.findings, fix);
            }
            Shown::Network(f) => {
                if f.is_empty() {
                    ui.colored_label(Color32::from_rgb(70, 190, 110), tr("Hittade inga fel i nätet."));
                } else {
                    ui.label(trf(format!("Hittade {} sak(er) att titta på:", f.len())));
                    findings_ui(ui, f, fix);
                }
            }
        }
        if !matches!(self.shown, Shown::Nothing) {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button(tr("Kopiera rapporten")).clicked() {
                    *copy = true;
                }
                if ui
                    .button(tr("Fråga AI:n"))
                    .on_hover_text(tr(
                        "Fyller i assistentens textfält. Inget skickas förrän du trycker.",
                    ))
                    .clicked()
                {
                    *ask = true;
                }
                if self.copied {
                    ui.label(RichText::new(tr("Kopierad.")).weak());
                }
            });
            ui.label(
                RichText::new(tr(
                    "Klistra in i din AI-assistent, eller låt den köra natlabb_troubleshoot via MCP.",
                ))
                .weak()
                .small(),
            );
        }
    }
}

fn findings_ui(ui: &mut egui::Ui, findings: &[Finding], fix: &mut Option<(Vec<Edit>, String)>) {
    for (i, f) in findings.iter().enumerate() {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                badge(ui, f.certainty);
                ui.label(trl(&f.message));
            });
            if !f.evidence.is_empty() {
                egui::CollapsingHeader::new(tr("Underlag"))
                    .id_salt(("ts_ev", i))
                    .default_open(false)
                    .show(ui, |ui| {
                        for e in &f.evidence {
                            ui.label(RichText::new(trl(e)).monospace().small());
                        }
                    });
            }
            if !f.fix_text.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(tr("Förslag:")).strong());
                    ui.label(trl(&f.fix_text));
                });
                if !f.fix.is_empty()
                    && ui
                        .button(tr("Tillämpa…"))
                        .on_hover_text(tr("Du får se ändringarna först."))
                        .clicked()
                {
                    *fix = Some((f.fix.clone(), trl(&f.fix_text).into_owned()));
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;
    use crate::pathtrace::Hop;

    fn lab() -> (Topology, NodeId, NodeId, NodeId, NodeId) {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let r = t.add_node(NodeKind::Router, [1.0, 0.0]);
        let b = t.add_node(NodeKind::Pc, [2.0, 0.0]);
        let sw = t.add_node(NodeKind::Switch, [3.0, 0.0]);
        (t, a, r, b, sw)
    }

    fn hop(node: NodeId) -> Hop {
        Hop {
            node,
            in_iface: String::new(),
            out_iface: String::new(),
            links: vec![],
            note: String::new(),
            nat: None,
            firewall: None,
            tunnel: None,
        }
    }

    fn trace(from: NodeId, hops: Vec<Hop>, to_node: Option<NodeId>, outcome: Outcome) -> Trace {
        Trace {
            from,
            to_ip: "10.0.2.10".into(),
            to_node,
            hops,
            outcome,
            findings: vec![],
            live: false,
        }
    }

    #[test]
    fn l3_nodes_skip_switches() {
        let (t, a, r, b, _) = lab();
        assert_eq!(
            l3_nodes(&t).iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            [a, r, b]
        );
    }

    #[test]
    fn chips_reached() {
        let (t, a, r, b, _) = lab();
        let tr = trace(a, vec![hop(a), hop(r), hop(b)], Some(b), Outcome::Reached);
        let c = path_chips(&t, &tr);
        assert_eq!(
            c.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
            ["pc1", "r1", "pc2"]
        );
        assert!(c.iter().all(|x| x.1 == ChipState::Passed));
    }

    #[test]
    fn chips_stopped_mark_rest_not_reached() {
        let (t, a, r, _, _) = lab();
        let tr = trace(a, vec![hop(a), hop(r)], None, Outcome::Stopped { at: r });
        let c = path_chips(&t, &tr);
        assert_eq!(c[0].1, ChipState::Passed);
        assert_eq!(c[1], ("r1".to_string(), ChipState::Stopped));
        // Målet är en adress som aldrig nåddes.
        assert_eq!(c[2], ("10.0.2.10".to_string(), ChipState::NotReached));
    }

    #[test]
    fn chips_without_hops_still_show_source() {
        let (t, a, _, b, _) = lab();
        let tr = trace(a, vec![], Some(b), Outcome::Stopped { at: a });
        let c = path_chips(&t, &tr);
        assert_eq!(
            c,
            [
                ("pc1".into(), ChipState::Stopped),
                ("pc2".into(), ChipState::NotReached)
            ]
        );
    }

    #[test]
    fn highlight_flow() {
        let (t, a, ..) = lab();
        let mut w = TroubleshootWindow::new();
        let ctx = egui::Context::default();
        assert!(w.show(&ctx, &t).is_empty());
        w.open = true;
        ctx.begin_pass(egui::RawInput::default());
        let acts = w.show(&ctx, &t);
        ctx.end_pass().textures_delta.clear();
        assert!(acts.is_empty());
        w.set_trace(trace(a, vec![hop(a)], None, Outcome::Reached));
        assert!(w.highlight().is_some());
        ctx.begin_pass(egui::RawInput::default());
        let acts = w.show(&ctx, &t);
        ctx.end_pass().textures_delta.clear();
        assert!(matches!(
            acts.as_slice(),
            [TroubleshootAction::Highlight(Some(_))]
        ));
        // Stängs fönstret tas markeringen bort.
        w.open = false;
        assert!(w.highlight().is_none());
        assert_eq!(w.show(&ctx, &t), [TroubleshootAction::Highlight(None)]);
        assert!(w.show(&ctx, &t).is_empty());
    }
}
