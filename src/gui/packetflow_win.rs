//! Fönstret "Paketflöde": följ ett ping genom nätet, steg för steg.
//!
//! Fönstret kör ingenting själv. `ui` returnerar en `PacketFlowAction`:
//! - `Simulate`: appen kör `packetflow::simulate_ping(topo, from, &to, live_state)`
//!   (med `live` läser den av det byggda nätet först) och lämnar svaret med
//!   `set_flow`, eller felet med `set_error`.
//! - `Observe`: appen kör en riktig ping med fångster på länkarna, tolkar dem med
//!   `packetflow::observed_from_capture` och lämnar svaret med `set_flow`.
//! - `Highlight`: paketet som ritytan ska rita (`paint_packet`), eller `None`
//!   när det ska tas bort (fönstret stängs eller inget flöde finns).

use crate::i18n::{tr, trf, trl};
use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Pos2, RichText, Stroke, StrokeKind, vec2};

use crate::model::{NodeId, NodeKind, Topology};
use crate::packetflow::{Flow, Headers, Layer, Location, Source, Step, StepKind};

const L2_COLOR: Color32 = Color32::from_rgb(70, 140, 230);
const L3_COLOR: Color32 = Color32::from_rgb(235, 150, 50);
const DROP_COLOR: Color32 = Color32::from_rgb(210, 60, 60);
const OK_COLOR: Color32 = Color32::from_rgb(60, 170, 100);

/// Paketet som ritytan ska rita just nu.
#[derive(Clone, Debug, PartialEq)]
pub struct FlowCursor {
    pub at: Location,
    /// Hur långt längs kabeln (0 = i första änden, 1 = i andra). För en nod: 0.
    pub progress: f32,
    pub color: Color32,
    /// Kort text på paketet: `ARP`, `ICMP`, `VXLAN`, `STOPP`.
    pub label: String,
}

/// Det fönstret ber appen göra.
#[derive(Clone, Debug, PartialEq)]
pub enum PacketFlowAction {
    /// Kör `packetflow::simulate_ping` och kalla sedan `set_flow` (eller `set_error`).
    /// `live`: läs av det byggda nätet först (MAC-adresser och tillstånd).
    Simulate { from: NodeId, to: String, live: bool },
    /// Kör en riktig ping med fångster, tolka med `observed_from_capture` och kalla `set_flow`.
    Observe { from: NodeId, to: String },
    /// Paketet att rita i ritytan (`None` = rita inget).
    Highlight(Option<FlowCursor>),
}

pub struct PacketFlowWindow {
    pub open: bool,
    from: Option<NodeId>,
    to: String,
    live: bool,
    flow: Option<Flow>,
    /// Aktuellt steg och hur långt det har kommit (0..1).
    step: usize,
    progress: f32,
    playing: bool,
    /// Steg per sekund.
    speed: f32,
    error: Option<String>,
    busy: bool,
    /// Listan ska rulla till aktuellt steg.
    scroll_to_step: bool,
    /// Senast skickade markering.
    sent: Option<FlowCursor>,
    sent_any: bool,
}

impl Default for PacketFlowWindow {
    fn default() -> Self {
        PacketFlowWindow::new()
    }
}

/// Som [`kind_label`], men IPv6-grannupptäckten heter ND i stället för ARP.
fn step_label(s: &Step) -> &'static str {
    match s.kind {
        StepKind::ArpRequest if s.is_nd() => tr("ND-fråga"),
        StepKind::ArpReply if s.is_nd() => tr("ND-svar"),
        _ => kind_label(&s.kind),
    }
}

/// Kort svensk etikett för ett stegs typ.
pub fn kind_label(k: &StepKind) -> &'static str {
    match k {
        StepKind::ArpRequest => tr("ARP-fråga"),
        StepKind::ArpReply => tr("ARP-svar"),
        StepKind::ArpCached => tr("ARP-cache"),
        StepKind::Frame => tr("Ethernet-ram"),
        StepKind::SwitchLearn => tr("Switch lär"),
        StepKind::SwitchFlood => tr("Switch flödar"),
        StepKind::SwitchForward => tr("Switch skickar"),
        StepKind::VlanTag => tr("VLAN-tagg på"),
        StepKind::VlanUntag => tr("VLAN-tagg av"),
        StepKind::Route => tr("Routing"),
        StepKind::Nat => tr("NAT"),
        StepKind::Firewall => tr("Brandvägg"),
        StepKind::VxlanEncap => tr("VXLAN in"),
        StepKind::VxlanDecap => tr("VXLAN ut"),
        StepKind::VpnEncap => tr("VPN in"),
        StepKind::VpnDecap => tr("VPN ut"),
        StepKind::Mpls => tr("MPLS"),
        StepKind::Srv6 => tr("SRv6"),
        StepKind::IcmpEchoRequest => tr("Echo Request"),
        StepKind::IcmpEchoReply => tr("Echo Reply"),
        StepKind::Drop { .. } => tr("STOPP"),
        StepKind::Deliver => tr("Framme"),
    }
}

fn step_color(s: &Step) -> Color32 {
    match s.kind {
        StepKind::Drop { .. } => DROP_COLOR,
        StepKind::Deliver => OK_COLOR,
        _ => match s.layer {
            Layer::L2 => L2_COLOR,
            Layer::L3 => L3_COLOR,
        },
    }
}

/// Enheter som kan vara avsändare: allt med en IP-stack.
fn senders(topo: &Topology) -> Vec<(NodeId, String)> {
    topo.nodes
        .iter()
        .filter(|n| !n.kind.is_switch() && n.kind != NodeKind::External)
        .map(|n| (n.id, n.name.clone()))
        .collect()
}

/// Rutan där paketet ligger: en punkt mellan `from` och `to` (för en nod: samma punkt två gånger).
pub fn cursor_pos(cursor: &FlowCursor, from: Pos2, to: Pos2) -> Pos2 {
    match cursor.at {
        Location::Node(_) => from,
        Location::Link { .. } => from.lerp(to, cursor.progress.clamp(0.0, 1.0)),
    }
}

/// Ritar paketet (ett kuvert med en etikett) på ritytan. För en kabel: ändpunkterna i den ordning
/// `Location::Link { from_node, to_node }` anger. För en nod: nodens plats som både `from` och `to`.
pub fn paint_packet(painter: &egui::Painter, cursor: &FlowCursor, from: Pos2, to: Pos2) {
    let c = cursor_pos(cursor, from, to);
    let r = egui::Rect::from_center_size(c, vec2(40.0, 24.0));
    let shadow = r.translate(vec2(1.5, 2.0));
    painter.rect_filled(shadow, CornerRadius::same(5), Color32::from_black_alpha(70));
    painter.rect_filled(r, CornerRadius::same(5), cursor.color);
    painter.rect_stroke(
        r,
        CornerRadius::same(5),
        Stroke::new(1.5, Color32::WHITE),
        StrokeKind::Inside,
    );
    if cursor.label == "STOPP" {
        let s = Stroke::new(2.5, Color32::WHITE);
        painter.line_segment([r.center() + vec2(-6.0, -6.0), r.center() + vec2(6.0, 6.0)], s);
        painter.line_segment([r.center() + vec2(-6.0, 6.0), r.center() + vec2(6.0, -6.0)], s);
        return;
    }
    // Kuvertets flik.
    let flap = Stroke::new(1.0, Color32::from_white_alpha(170));
    painter.line_segment(
        [r.left_top() + vec2(2.0, 2.0), r.center_top() + vec2(0.0, 8.0)],
        flap,
    );
    painter.line_segment(
        [r.right_top() + vec2(-2.0, 2.0), r.center_top() + vec2(0.0, 8.0)],
        flap,
    );
    painter.text(
        r.center() + vec2(0.0, 4.0),
        Align2::CENTER_CENTER,
        &cursor.label,
        FontId::proportional(10.0),
        Color32::WHITE,
    );
}

impl PacketFlowWindow {
    pub fn new() -> Self {
        PacketFlowWindow {
            open: false,
            from: None,
            to: String::new(),
            live: true,
            flow: None,
            step: 0,
            progress: 0.0,
            playing: false,
            speed: 0.8,
            error: None,
            busy: false,
            scroll_to_step: false,
            sent: None,
            sent_any: false,
        }
    }

    /// Fyller i avsändaren och målet (t.ex. från ett högerklick) och öppnar fönstret.
    pub fn open_with(&mut self, from: Option<NodeId>, to: &str) {
        self.open = true;
        if from.is_some() {
            self.from = from;
        }
        if !to.is_empty() {
            self.to = to.to_string();
        }
    }

    /// Glömmer flödet, felet och valen (när ritningen byts ut mot en annan).
    pub fn reset_flow(&mut self) {
        self.from = None;
        self.to.clear();
        self.flow = None;
        self.error = None;
        self.busy = false;
        self.step = 0;
        self.progress = 0.0;
        self.playing = false;
        self.scroll_to_step = false;
    }

    /// Svar på `Simulate`/`Observe`. Startar uppspelningen från början.
    pub fn set_flow(&mut self, flow: Flow) {
        self.busy = false;
        self.error = None;
        self.flow = Some(flow);
        self.step = 0;
        self.progress = 0.0;
        self.playing = true;
        self.scroll_to_step = true;
    }

    /// Svaret blev ett fel (t.ex. okänt mål).
    pub fn set_error(&mut self, message: String) {
        self.busy = false;
        self.error = Some(message);
    }

    pub fn flow(&self) -> Option<&Flow> {
        self.flow.as_ref()
    }

    pub fn current_step(&self) -> Option<&Step> {
        self.flow.as_ref().and_then(|f| f.steps.get(self.step))
    }

    pub fn is_playing(&self) -> bool {
        self.playing
    }

    /// Paketet som ritytan ska rita (bara när fönstret är öppet och ett flöde finns).
    pub fn cursor(&self) -> Option<FlowCursor> {
        if !self.open {
            return None;
        }
        let s = self.current_step()?;
        Some(FlowCursor {
            at: s.at,
            progress: if s.is_on_link() { self.progress } else { 0.0 },
            color: step_color(s),
            label: if matches!(s.kind, StepKind::Drop { .. }) {
                tr("STOPP").into()
            } else {
                s.packet_label().into()
            },
        })
    }

    fn len(&self) -> usize {
        self.flow.as_ref().map_or(0, |f| f.steps.len())
    }

    fn goto(&mut self, step: usize) {
        self.step = step.min(self.len().saturating_sub(1));
        self.progress = 0.0;
        self.scroll_to_step = true;
    }

    /// Flyttar fram animationen `dt` sekunder.
    fn advance(&mut self, dt: f32) {
        if !self.playing || self.len() == 0 {
            return;
        }
        self.progress += dt.max(0.0) * self.speed;
        while self.progress >= 1.0 {
            if self.step + 1 >= self.len() {
                self.progress = 1.0;
                self.playing = false;
                return;
            }
            self.progress -= 1.0;
            self.step += 1;
            self.scroll_to_step = true;
        }
    }

    fn banner(&self, ui: &mut egui::Ui) {
        let (text, color) = match self.flow.as_ref().map(|f| f.source) {
            Some(Source::Observed) => (
                tr("OBSERVERAT — från verklig trafik i det byggda nätet"),
                Color32::from_rgb(30, 120, 70),
            ),
            _ => (
                tr("PEDAGOGISK SIMULERING — så här bör paketet gå enligt ritningen"),
                Color32::from_rgb(40, 90, 170),
            ),
        };
        egui::Frame::new()
            .fill(color)
            .corner_radius(CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(text).strong().size(15.0).color(Color32::WHITE));
            });
    }

    /// Ritar fönstret om det är öppet. Anropas varje bildruta.
    pub fn ui(&mut self, ctx: &egui::Context, topo: &Topology) -> Option<PacketFlowAction> {
        if !self.open {
            if self.sent_any {
                self.sent_any = false;
                self.sent = None;
                self.playing = false;
                return Some(PacketFlowAction::Highlight(None));
            }
            return None;
        }
        let nodes = senders(topo);
        if self.from.is_none_or(|f| !nodes.iter().any(|(id, _)| *id == f)) {
            self.from = nodes.first().map(|(id, _)| *id);
        }
        if self.playing {
            let dt = ctx.input(|i| i.stable_dt).min(0.1);
            self.advance(dt);
            ctx.request_repaint();
        }

        let mut open = self.open;
        let mut action: Option<PacketFlowAction> = None;
        egui::Window::new(tr("Paketflöde"))
            .open(&mut open)
            .collapsible(false)
            .default_width(620.0)
            .anchor(Align2::RIGHT_TOP, [-10.0, 40.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .max_height((ctx.content_rect().height() - 120.0).max(200.0))
                    .show(ui, |ui| {
                        action = self.contents(ui, topo, &nodes);
                    });
            });
        self.open = open;

        // Markering till ritytan: varje bildruta under uppspelning, annars när den ändras.
        if action.is_none() {
            let cur = self.cursor();
            if self.playing || cur != self.sent {
                self.sent = cur.clone();
                self.sent_any = cur.is_some();
                action = Some(PacketFlowAction::Highlight(cur));
            }
        }
        action
    }

    fn contents(
        &mut self,
        ui: &mut egui::Ui,
        topo: &Topology,
        nodes: &[(NodeId, String)],
    ) -> Option<PacketFlowAction> {
        let mut action = None;
        self.banner(ui);
        ui.add_space(4.0);
        ui.label(tr(
            "Välj var paketet startar och vart det ska, och följ ett ping genom nätet steg för steg.",
        ));
        egui::Grid::new("pf_pick")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label(tr("Från:"));
                let cur = self
                    .from
                    .and_then(|f| nodes.iter().find(|(id, _)| *id == f))
                    .map(|(_, n)| n.clone())
                    .unwrap_or_else(|| tr("(inga enheter)").into());
                egui::ComboBox::from_id_salt("pf_from")
                    .selected_text(cur)
                    .show_ui(ui, |ui| {
                        for (id, name) in nodes {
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
                    );
                    egui::ComboBox::from_id_salt("pf_to")
                        .selected_text(tr("Välj enhet"))
                        .show_ui(ui, |ui| {
                            for (_, name) in nodes {
                                if ui.selectable_label(self.to == *name, name).clicked() {
                                    self.to = name.clone();
                                }
                            }
                        });
                });
                ui.end_row();
            });
        ui.checkbox(
            &mut self.live,
            tr("Läs av det byggda nätet (riktiga MAC-adresser och tillstånd)"),
        );
        ui.horizontal(|ui| {
            let can = self.from.is_some() && !self.to.trim().is_empty() && !self.busy;
            if ui
                .add_enabled(can, egui::Button::new(tr("Simulera ping")))
                .clicked()
                && let Some(from) = self.from
            {
                self.busy = true;
                self.error = None;
                action = Some(PacketFlowAction::Simulate {
                    from,
                    to: self.to.trim().to_string(),
                    live: self.live,
                });
            }
            if ui
                .add_enabled(can, egui::Button::new(tr("Observera riktig ping")))
                .on_hover_text(tr(
                    "Kör en riktig ping i det byggda nätet och fångar ramarna på kablarna.",
                ))
                .clicked()
                && let Some(from) = self.from
            {
                self.busy = true;
                self.error = None;
                action = Some(PacketFlowAction::Observe {
                    from,
                    to: self.to.trim().to_string(),
                });
            }
            if self.busy {
                ui.spinner();
            }
        });
        if let Some(e) = &self.error {
            ui.colored_label(DROP_COLOR, trl(e));
        }
        if self.flow.is_none() {
            ui.add_space(6.0);
            ui.weak(tr("Inget flöde än. Tryck på Simulera ping."));
            return action;
        }

        ui.separator();
        self.controls(ui);
        if let Some(f) = &self.flow {
            let col = if f.delivered { OK_COLOR } else { DROP_COLOR };
            ui.colored_label(col, trl(&f.summary));
            if f.source == Source::Simulation {
                ui.weak(if f.observed_macs {
                    tr("MAC-adresserna är avlästa från det byggda nätet.")
                } else {
                    tr("MAC-adresserna är påhittade men fasta (02:00:…) i den här simuleringen.")
                });
            }
        }
        ui.horizontal(|ui| {
            legend(ui, L2_COLOR, tr("Lager 2 (switchning)"));
            legend(ui, L3_COLOR, tr("Lager 3 (routing)"));
            legend(ui, DROP_COLOR, tr("Stopp"));
            legend(ui, OK_COLOR, tr("Framme"));
        });
        self.step_list(ui, topo);
        ui.separator();
        self.details(ui, topo);
        action
    }

    fn controls(&mut self, ui: &mut egui::Ui) {
        let n = self.len();
        ui.horizontal(|ui| {
            if ui.button(tr("Till början")).clicked() {
                self.playing = false;
                self.goto(0);
            }
            if ui
                .add_enabled(
                    self.step > 0 || self.progress > 0.0,
                    egui::Button::new(tr("Bakåt")),
                )
                .clicked()
            {
                self.playing = false;
                self.goto(self.step.saturating_sub(1));
            }
            let label = if self.playing { tr("Pausa") } else { tr("Spela") };
            if ui.button(label).clicked() {
                if self.playing {
                    self.playing = false;
                } else {
                    if self.step + 1 >= n && self.progress >= 1.0 {
                        self.goto(0);
                    }
                    self.playing = true;
                }
            }
            if ui
                .add_enabled(self.step + 1 < n, egui::Button::new(tr("Framåt")))
                .clicked()
            {
                self.playing = false;
                self.goto(self.step + 1);
            }
            ui.label(trf(format!("Steg {} av {}", self.step + 1, n)));
        });
        ui.horizontal(|ui| {
            ui.label(tr("Hastighet:"));
            ui.add(
                egui::Slider::new(&mut self.speed, 0.2..=4.0)
                    .suffix(tr(" steg/s"))
                    .logarithmic(true),
            );
        });
    }

    fn step_list(&mut self, ui: &mut egui::Ui, topo: &Topology) {
        let Some(flow) = &self.flow else { return };
        let mut pick = None;
        let scroll = std::mem::take(&mut self.scroll_to_step);
        egui::ScrollArea::vertical()
            .id_salt("pf_steps")
            .max_height(200.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, s) in flow.steps.iter().enumerate() {
                    let col = step_color(s);
                    let place = place_name(topo, s.at);
                    let text =
                        RichText::new(format!("{:>2}. {} — {}", i + 1, step_label(s), place)).color(col);
                    let r = ui.selectable_label(i == self.step, text);
                    if r.clicked() {
                        pick = Some(i);
                    }
                    if i == self.step && scroll {
                        r.scroll_to_me(Some(egui::Align::Center));
                    }
                }
            });
        if let Some(i) = pick {
            self.playing = false;
            self.goto(i);
        }
    }

    fn details(&self, ui: &mut egui::Ui, topo: &Topology) {
        let Some(flow) = &self.flow else { return };
        let Some(s) = flow.steps.get(self.step) else {
            return;
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(step_label(s)).strong().color(step_color(s)));
            ui.label(match s.layer {
                Layer::L2 => tr("Lager 2"),
                Layer::L3 => tr("Lager 3"),
            });
            if let Some(t) = s.t_secs {
                ui.weak(format!("t = +{t:.6} s"));
            }
        });
        ui.add(egui::Label::new(trl(&s.text)).wrap());
        let why = layer_explanation(s);
        if !why.is_empty() {
            ui.add_space(2.0);
            ui.add(egui::Label::new(RichText::new(why).italics().weak()).wrap());
        }
        if let StepKind::Drop { reason } = &s.kind {
            ui.colored_label(DROP_COLOR, trf(format!("Varför: {reason}")));
        }
        if !s.flood_ports.is_empty() {
            ui.label(trf(format!("Flödas ut på: {}", s.flood_ports.join(", "))));
        }
        // Rubriker.
        let hdr_empty = s.headers == Headers::default();
        if !hdr_empty {
            ui.add_space(4.0);
            ui.label(RichText::new(tr("Rubriker i paketet")).strong());
            headers_ui(ui, &s.headers, "pf_h", false);
        }
        // MAC-tabell: den senaste som hör till steget eller före det.
        let table = flow.steps[..=self.step]
            .iter()
            .rev()
            .find_map(|x| x.mac_table_after.as_ref());
        if let Some((sw, rows)) = table {
            ui.add_space(4.0);
            let name = topo.node(*sw).map(|n| n.name.as_str()).unwrap_or("?");
            ui.label(RichText::new(trf(format!("MAC-tabell i {name}"))).strong());
            egui::Grid::new("pf_mactab")
                .striped(true)
                .num_columns(3)
                .show(ui, |ui| {
                    ui.label(RichText::new(tr("MAC-adress")).weak());
                    ui.label(RichText::new(tr("Port")).weak());
                    ui.label(RichText::new(tr("VLAN")).weak());
                    ui.end_row();
                    let newest = rows.len().saturating_sub(1);
                    for (i, (mac, port, vlan)) in rows.iter().enumerate() {
                        let fresh =
                            s.mac_table_after.is_some() && i == newest && s.kind == StepKind::SwitchLearn;
                        let mac_t = RichText::new(mac).monospace();
                        ui.label(if fresh {
                            mac_t.color(L2_COLOR).strong()
                        } else {
                            mac_t
                        });
                        ui.label(port);
                        ui.label(vlan.map(|v| v.to_string()).unwrap_or_else(|| "-".into()));
                        ui.end_row();
                    }
                });
        }
        if !flow.findings.is_empty() && matches!(s.kind, StepKind::Drop { .. }) {
            ui.add_space(4.0);
            ui.label(RichText::new(tr("Fynd")).strong());
            for f in flow.findings.iter().take(3) {
                ui.add(egui::Label::new(format!("• {}", trl(&f.message))).wrap());
            }
        }
    }
}

fn legend(ui: &mut egui::Ui, color: Color32, text: &str) {
    let (r, _) = ui.allocate_exact_size(vec2(12.0, 12.0), egui::Sense::hover());
    ui.painter().rect_filled(r, CornerRadius::same(2), color);
    ui.label(text);
    ui.add_space(6.0);
}

fn place_name(topo: &Topology, at: Location) -> String {
    let name = |id: NodeId| {
        topo.node(id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| format!("#{id}"))
    };
    match at {
        Location::Node(n) => name(n),
        Location::Link {
            from_node, to_node, ..
        } => format!("{} -> {}", name(from_node), name(to_node)),
    }
}

/// Skillnaden mellan lager 2 och lager 3 i just det här steget.
fn layer_explanation(s: &Step) -> &'static str {
    match s.kind {
        StepKind::SwitchLearn | StepKind::SwitchFlood | StepKind::SwitchForward => tr(
            "Lager 2: switchen tittar bara på MAC-adresserna (och VLAN). IP-rubriken rörs inte och TTL ändras inte.",
        ),
        StepKind::VlanTag | StepKind::VlanUntag => {
            tr("Lager 2: 802.1Q-taggen sitter i Ethernet-rubriken. IP-paketet inuti är orört.")
        }
        StepKind::Route => tr(
            "Lager 3: routern tittar på mål-IP-adressen, väljer utgång i routingtabellen, minskar TTL och bygger en ny Ethernet-ram med nya MAC-adresser.",
        ),
        StepKind::Nat => tr(
            "Lager 3: NAT skriver om en adress i IP-rubriken (källNAT ut genom WAN eller DNAT för en vidarebefordrad port). MAC-adresserna och TTL ändras inte.",
        ),
        StepKind::Firewall => tr(
            "Lager 3: brandväggen i forward-kedjan jämför paketets gränssnitt, adresser, protokoll och port med reglerna i ordning. Den första regeln som matchar avgör.",
        ),
        StepKind::ArpRequest | StepKind::ArpReply | StepKind::ArpCached if s.is_nd() => tr(
            "Lager 2: IPv6 har ingen ARP. Grannupptäckten (ND, ICMPv6) översätter nästa hopps adress till en MAC-adress med en multicastfråga.",
        ),
        StepKind::ArpRequest | StepKind::ArpReply | StepKind::ArpCached => tr(
            "Lager 2: ARP översätter nästa hopps IP-adress till en MAC-adress. Frågan är broadcast, svaret går direkt till frågaren.",
        ),
        StepKind::VxlanEncap | StepKind::VxlanDecap => tr(
            "Ramen (lager 2) bärs som UDP-data över ett IP-nät (lager 3). Underlay ser bara de yttre rubrikerna.",
        ),
        StepKind::VpnEncap | StepKind::VpnDecap => tr(
            "Lager 3: VPN-gatewayn lägger IP-paketet som UDP-data (IPsec: krypterat som ESP, IP-protokoll 50) i en tunnel till den andra gatewayn. Kabeln mellan dem ser bara det yttre paketet.",
        ),
        StepKind::Frame => {
            tr("Samma ram följer kabeln. MAC-adresserna ändras bara när en router gör en ny ram.")
        }
        _ => "",
    }
}

fn headers_ui(ui: &mut egui::Ui, h: &Headers, id: &str, inner: bool) {
    let title = |t: &str| {
        if inner {
            trf(format!("Inre: {t}"))
        } else {
            t.to_string()
        }
    };
    if let Some(e) = &h.eth {
        egui::CollapsingHeader::new(title(tr("Ethernet II")))
            .id_salt((id, "eth"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "ethg")).num_columns(2).show(ui, |ui| {
                    row(ui, tr("Käll-MAC"), &e.src_mac);
                    row(ui, tr("Mål-MAC"), &e.dst_mac);
                    row(
                        ui,
                        tr("Typ"),
                        &format!("0x{:04x} ({})", e.ethertype, ethertype_name(e.ethertype)),
                    );
                });
            });
        if let Some(v) = e.vlan {
            let outer = e.cvlan.is_some();
            egui::CollapsingHeader::new(title(if outer {
                tr("802.1ad (yttre tagg, QinQ)")
            } else {
                tr("802.1Q (VLAN-tagg)")
            }))
            .id_salt((id, "vlan"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "vlang")).num_columns(2).show(ui, |ui| {
                    row(ui, tr("VLAN-id"), &v.to_string());
                    row(ui, tr("TPID"), if outer { "0x88a8" } else { "0x8100" });
                });
            });
        }
        if let Some(v) = e.cvlan {
            egui::CollapsingHeader::new(title(tr("802.1Q (kundens tagg)")))
                .id_salt((id, "cvlan"))
                .default_open(true)
                .show(ui, |ui| {
                    egui::Grid::new((id, "cvlang")).num_columns(2).show(ui, |ui| {
                        row(ui, tr("VLAN-id"), &v.to_string());
                        row(ui, tr("TPID"), "0x8100");
                    });
                });
        }
    }
    if let Some(a) = &h.arp {
        let nd = a.target_ip.is_ipv6();
        egui::CollapsingHeader::new(title(if nd { tr("Grannupptäckt (ND)") } else { tr("ARP") }))
            .id_salt((id, "arp"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "arpg")).num_columns(2).show(ui, |ui| {
                    row(
                        ui,
                        tr("Operation"),
                        if a.op == 1 {
                            tr("1 (fråga, request)")
                        } else {
                            tr("2 (svar, reply)")
                        },
                    );
                    row(ui, tr("Avsändar-MAC"), &a.sender_mac);
                    row(ui, tr("Avsändar-IP"), &a.sender_ip.to_string());
                    row(ui, tr("Mål-MAC"), &a.target_mac);
                    row(ui, tr("Mål-IP"), &a.target_ip.to_string());
                });
            });
    }
    if let Some(i) = &h.ip {
        egui::CollapsingHeader::new(title(if i.dst.is_ipv6() { tr("IPv6") } else { tr("IPv4") }))
            .id_salt((id, "ip"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "ipg")).num_columns(2).show(ui, |ui| {
                    row(ui, tr("Källa"), &i.src.to_string());
                    row(ui, tr("Mål"), &i.dst.to_string());
                    row(ui, tr("TTL"), &i.ttl.to_string());
                    row(
                        ui,
                        tr("Protokoll"),
                        &format!("{} ({})", i.proto, proto_name(i.proto)),
                    );
                });
            });
    }
    if let Some(v) = &h.vpn {
        egui::CollapsingHeader::new(title(if v.is_esp() {
            tr("ESP (IPsec)")
        } else if v.gre.is_some() {
            tr("GRE")
        } else {
            tr("UDP + VPN")
        }))
        .id_salt((id, "vpn"))
        .default_open(true)
        .show(ui, |ui| {
            egui::Grid::new((id, "vpng")).num_columns(2).show(ui, |ui| {
                if let Some(g) = v.gre {
                    if g.key != 0 {
                        row(ui, tr("GRE-nyckel"), &g.key.to_string());
                    }
                    if !g.ipsec {
                        row(ui, tr("Innehåll"), tr("det vanliga IP-paketet, okrypterat"));
                        return;
                    }
                } else {
                    row(ui, tr("Motor"), tr(v.engine.label()));
                }
                if v.is_esp() {
                    let what = if v.gre.is_some() {
                        "krypterat (ESP i transportläge, GRE inuti)"
                    } else {
                        "krypterat (ESP i tunnelläge)"
                    };
                    row(ui, tr("Innehåll"), tr(what));
                } else {
                    row(ui, tr("UDP källport"), &v.udp_src.to_string());
                    row(ui, tr("UDP målport"), &v.udp_dst.to_string());
                }
            });
        });
    }
    if !h.mpls.is_empty() {
        egui::CollapsingHeader::new(title(tr("MPLS")))
            .id_salt((id, "mpls"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "mplsg")).num_columns(2).show(ui, |ui| {
                    for (i, l) in h.mpls.iter().enumerate() {
                        row(ui, &trf(format!("Etikett {}", i + 1)), l);
                    }
                });
            });
    }
    if !h.srv6.is_empty() {
        egui::CollapsingHeader::new(title(tr("IPv6 + segmentlista (SRH)")))
            .id_salt((id, "srv6"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "srv6g")).num_columns(2).show(ui, |ui| {
                    for (i, l) in h.srv6.iter().enumerate() {
                        row(ui, &trf(format!("Segment {}", i + 1)), l);
                    }
                });
            });
    }
    if let Some(v) = &h.vxlan {
        egui::CollapsingHeader::new(title(tr("UDP + VXLAN")))
            .id_salt((id, "vx"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "vxg")).num_columns(2).show(ui, |ui| {
                    row(ui, tr("UDP källport"), &v.udp_src.to_string());
                    row(ui, tr("UDP målport"), &v.udp_dst.to_string());
                    row(ui, tr("VNI"), &v.vni.to_string());
                });
            });
    }
    if let Some(c) = &h.icmp {
        egui::CollapsingHeader::new(title(tr("ICMP")))
            .id_salt((id, "icmp"))
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new((id, "icmpg")).num_columns(2).show(ui, |ui| {
                    let t = match c.type_ {
                        8 => tr("8 (Echo Request)").to_string(),
                        0 => tr("0 (Echo Reply)").to_string(),
                        n => n.to_string(),
                    };
                    row(ui, tr("Typ"), &t);
                    row(ui, tr("Kod"), &c.code.to_string());
                    row(ui, tr("Id"), &c.id.to_string());
                    row(ui, tr("Sekvens"), &c.seq.to_string());
                });
            });
    }
    if let Some(inner_h) = &h.inner {
        ui.label(RichText::new(tr("Den inkapslade ramen")).strong());
        headers_ui(ui, inner_h, &format!("{id}i"), true);
    }
}

fn row(ui: &mut egui::Ui, k: &str, v: &str) {
    ui.label(RichText::new(k).weak());
    ui.label(RichText::new(v).monospace());
    ui.end_row();
}

fn ethertype_name(t: u16) -> &'static str {
    match t {
        0x0800 => tr("IPv4"),
        0x0806 => tr("ARP"),
        0x86dd => tr("IPv6"),
        0x8100 => tr("802.1Q"),
        0x88a8 => "802.1ad",
        _ => tr("annan"),
    }
}

fn proto_name(p: u8) -> &'static str {
    match p {
        1 => tr("ICMP"),
        6 => tr("TCP"),
        17 => tr("UDP"),
        50 => tr("ESP"),
        58 => tr("ICMPv6"),
        _ => tr("annat"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packetflow::{self, LinkCapture};

    fn lab(id: &str) -> Topology {
        (crate::templates::all()
            .into_iter()
            .find(|t| t.id == id)
            .unwrap()
            .build)()
    }

    fn node(t: &Topology, name: &str) -> NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    fn frame(w: &mut PacketFlowWindow, ctx: &egui::Context, t: &Topology) -> Option<PacketFlowAction> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(Pos2::ZERO, vec2(1200.0, 900.0))),
            predicted_dt: 0.1,
            ..Default::default()
        };
        ctx.begin_pass(input);
        let a = w.ui(ctx, t);
        ctx.end_pass().textures_delta.clear();
        a
    }

    #[test]
    fn closed_window_is_silent_and_clears_highlight() {
        let t = lab("01a");
        let ctx = egui::Context::default();
        let mut w = PacketFlowWindow::new();
        assert_eq!(frame(&mut w, &ctx, &t), None);
        w.open = true;
        w.set_flow(packetflow::simulate_ping(&t, node(&t, "a"), "b", None).unwrap());
        assert!(matches!(
            frame(&mut w, &ctx, &t),
            Some(PacketFlowAction::Highlight(Some(_)))
        ));
        w.open = false;
        assert_eq!(frame(&mut w, &ctx, &t), Some(PacketFlowAction::Highlight(None)));
        assert_eq!(frame(&mut w, &ctx, &t), None);
        assert!(w.cursor().is_none());
    }

    #[test]
    fn renders_empty_and_every_step_of_every_flow_without_panic() {
        let ctx = egui::Context::default();
        for (lab_id, from, to) in [
            ("01a", "a", "b"),
            ("01b", "fil", "eko"),
            ("02a", "vm-a", "vm-b"),
            ("nordvik", "fil", "bos"),
            ("nordvik", "fil", "eko"),
        ] {
            let t = lab(lab_id);
            let mut w = PacketFlowWindow::new();
            w.open = true;
            frame(&mut w, &ctx, &t);
            w.set_flow(packetflow::simulate_ping(&t, node(&t, from), to, None).unwrap());
            for i in 0..w.len() {
                w.goto(i);
                w.progress = 0.5;
                frame(&mut w, &ctx, &t);
            }
        }
    }

    #[test]
    fn renders_drop_and_observed_flow() {
        let ctx = egui::Context::default();
        let mut t = lab("01b");
        let r = node(&t, "r");
        t.node_mut(r).unwrap().ns.forwarding = false;
        let mut w = PacketFlowWindow::new();
        w.open = true;
        w.set_flow(packetflow::simulate_ping(&t, node(&t, "fil"), "eko", None).unwrap());
        w.goto(w.len() - 1);
        assert_eq!(w.cursor().unwrap().label, "STOPP");
        assert_eq!(w.cursor().unwrap().color, DROP_COLOR);
        frame(&mut w, &ctx, &t);
        // Observerad trafik.
        let t = lab("01a");
        let a = node(&t, "a");
        let la = t.links_of(a).next().unwrap().id;
        let cap = LinkCapture {
            link: la,
            text: "1700000000.000000 02:00:00:02:97:24 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 192.168.10.2 tell 192.168.10.1, length 28\n".into(),
        };
        w.set_flow(packetflow::observed_from_capture(&t, a, "192.168.10.2", &[cap]));
        assert_eq!(w.flow().unwrap().source, Source::Observed);
        frame(&mut w, &ctx, &t);
    }

    #[test]
    fn playback_advances_pauses_and_steps() {
        let t = lab("01a");
        let mut w = PacketFlowWindow::new();
        w.open = true;
        w.set_flow(packetflow::simulate_ping(&t, node(&t, "a"), "b", None).unwrap());
        assert!(w.is_playing());
        let n = w.len();
        w.speed = 1.0;
        w.advance(0.5);
        assert_eq!((w.step, w.progress > 0.4 && w.progress < 0.6), (0, true));
        w.advance(0.6);
        assert_eq!(w.step, 1);
        // Stegar bakåt och framåt, och paus.
        w.playing = false;
        w.goto(w.step + 1);
        assert_eq!(w.step, 2);
        w.advance(5.0);
        assert_eq!(w.step, 2, "ingen rörelse medan det är pausat");
        w.goto(0);
        assert_eq!((w.step, w.progress), (0, 0.0));
        w.goto(usize::MAX);
        assert_eq!(w.step, n - 1);
        // Spelar till slutet och stannar.
        w.goto(0);
        w.playing = true;
        w.speed = 4.0;
        for _ in 0..1000 {
            w.advance(0.1);
        }
        assert!(!w.is_playing());
        assert_eq!((w.step, w.progress), (n - 1, 1.0));
    }

    #[test]
    fn open_with_fills_fields_and_stays_quiet() {
        let t = lab("01a");
        let ctx = egui::Context::default();
        let mut w = PacketFlowWindow::new();
        w.open_with(Some(node(&t, "a")), "b");
        // Ett tryck simuleras genom att köra knapplogiken via ui(): här kontrolleras bara att
        // fönstret ritas med ifyllda fält och inte svarar med något utan tryck.
        let a = frame(&mut w, &ctx, &t);
        assert!(a.is_none(), "{a:?}");
        assert_eq!(w.from, Some(node(&t, "a")));
        w.set_error("Okänt mål".into());
        frame(&mut w, &ctx, &t);
    }

    #[test]
    fn paint_packet_runs_headless_and_positions_along_link() {
        let ctx = egui::Context::default();
        ctx.begin_pass(egui::RawInput::default());
        let painter = ctx.layer_painter(egui::LayerId::background());
        let link = FlowCursor {
            at: Location::Link {
                link: 1,
                from_node: 1,
                to_node: 2,
            },
            progress: 0.25,
            color: L2_COLOR,
            label: "ARP".into(),
        };
        let (a, b) = (Pos2::new(0.0, 0.0), Pos2::new(100.0, 40.0));
        assert_eq!(cursor_pos(&link, a, b), Pos2::new(25.0, 10.0));
        paint_packet(&painter, &link, a, b);
        let node = FlowCursor {
            at: Location::Node(1),
            progress: 0.9,
            color: DROP_COLOR,
            label: "STOPP".into(),
        };
        assert_eq!(cursor_pos(&node, a, a), a);
        paint_packet(&painter, &node, a, a);
        ctx.end_pass().textures_delta.clear();
    }
}
