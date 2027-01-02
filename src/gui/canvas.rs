//! Ritytan: enheter, kablar, verktyg, panorering och zoom.

use crate::i18n::{tr, trf, trl};
use std::collections::HashMap;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Painter, PointerButton, Pos2, Rect, Sense, Shape, Stroke,
    StrokeKind, Vec2, pos2, vec2,
};

use crate::gui::overview_win::{self, Theme};
use crate::model::{Appliance, LinkId, Node, NodeId, NodeKind, Topology};
use crate::overview::{Group, GroupKind};
use crate::status::StatusMap;
use crate::validate::{Problem, Severity};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    /// Markera, flytta, högerklicka.
    Select,
    /// Klicka på ritytan för att placera en enhet av den här sorten.
    Place(NodeKind),
    /// Klicka på ritytan för att placera en förinställd enhet (t.ex. webbserver).
    PlaceAppliance(Appliance),
    /// Klicka på en enhet och sedan på en annan för att dra en kabel.
    Cable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
pub enum Selection {
    #[default]
    None,
    Node(NodeId),
    Link(LinkId),
}

/// Ritytans eget tillstånd.
pub struct CanvasState {
    pub offset: Vec2,
    pub zoom: f32,
    pub tool: Tool,
    pub selection: Selection,
    /// Första enheten när en kabel dras.
    pub cable_from: Option<NodeId>,
    /// Visa gränssnittsnamn och adresser vid kablarnas ändar.
    pub show_labels: bool,
    /// Färgtema för ritytan och enheterna.
    pub theme: Theme,
    /// Rita nät och VLAN som genomskinliga hullar bakom enheterna.
    pub show_groups: bool,
    /// Rita även VLAN-hullar (av som standard: de korsar ofta nätens hullar).
    pub show_vlans: bool,
    /// Göm tipsraden (för PNG-export).
    pub hide_hints: bool,
    /// Andra datorer som inte går att nå just nu (se `crate::machines`).
    pub unreachable: std::collections::HashSet<u32>,
    /// Antal poddar per Kubernetes-nod i det byggda nätet.
    pub k8s_pods: std::collections::HashMap<NodeId, usize>,
    /// Ritytan visar en inspelning: inget kan flyttas, läggas till eller tas bort.
    pub read_only: bool,
    /// Text mitt på en kabel (trafiken i en uppspelning).
    pub link_notes: std::collections::HashMap<LinkId, String>,
}

impl Default for CanvasState {
    fn default() -> Self {
        CanvasState {
            offset: Vec2::ZERO,
            zoom: 1.0,
            tool: Tool::Select,
            selection: Selection::None,
            cable_from: None,
            show_labels: true,
            theme: Theme::default(),
            show_groups: false,
            show_vlans: false,
            hide_hints: false,
            unreachable: Default::default(),
            k8s_pods: Default::default(),
            read_only: false,
            link_notes: Default::default(),
        }
    }
}

/// Det som byggts på riktigt, för att visa läget i ritytan.
pub struct LiveView<'a> {
    /// Har topologin byggts (och inte rivits)?
    pub applied: bool,
    pub status: &'a StatusMap,
    /// Spanning tree-läget per switch (avläst i ett byggt nät).
    pub stp: &'a std::collections::BTreeMap<String, crate::stp::Bridge>,
    /// Trafik per länk, 0.0–1.0, som tonar ut. Ritas som ett sken längs kabeln.
    pub activity: &'a HashMap<LinkId, f32>,
    pub problems: &'a [Problem],
    /// VM-enheter vars QEMU körs just nu (får ett grönt "kör"-märke).
    pub running_vms: &'a std::collections::HashSet<NodeId>,
    /// Azure-noder med tunnel: sant = kontakt, falskt = ingen kontakt än.
    pub azure: &'a HashMap<NodeId, bool>,
    /// Vägen från Felsök nätet som ska markeras.
    pub trace: Option<&'a crate::pathtrace::Trace>,
    /// Enheter som är DHCP-servrar (får märket "DHCP").
    pub dhcp_servers: &'a std::collections::HashSet<NodeId>,
    /// Paketet från Paketflöde-fönstret som ska ritas (en kuvertpunkt på en kabel eller en enhet).
    pub flow: Option<&'a crate::gui::packetflow_win::FlowCursor>,
    /// Nät och VLAN att rita som hullar (när `CanvasState::show_groups` är på).
    pub groups: &'a [Group],
    /// Enheterna i det valda SIEM-larmet.
    pub marked: &'a [NodeId],
}

/// Saker ritytan ber appen göra.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanvasAction {
    /// Topologin ändrades (flytt avslutad, enhet/kabel tillagd eller borttagen).
    /// Appen sparar ett ångra-steg.
    Changed,
    /// Öppna konsolen för en enhet (dubbelklick eller högerklick).
    OpenConsole(NodeId),
    /// Kommandoraden (IOS-lik) på en router eller switch.
    Kommandorad(NodeId),
    /// Öppna ett riktigt terminalfönster i enhetens namnrymd.
    OpenTerminal(NodeId),
    /// Fånga trafik på kabeln, på den här enhetens ände.
    Capture { link: LinkId, at: NodeId },
    /// Öppna kabeln i Wireshark, på den här enhetens ände.
    Wireshark { link: LinkId, at: NodeId },
    /// Fånga till en PCAP-fil.
    CapturePcap { link: LinkId, at: NodeId },
    /// Starta VM:en med QEMU.
    StartVm(NodeId),
    /// Visa ping-dialogen med enheten som källa.
    Ping(NodeId),
    /// Öppna Mät hastighet med enheten som källa.
    Speedtest(NodeId),
    /// Öppna Felsök nätet med enheten som avsändare.
    FollowPath(NodeId),
    /// Öppna Paketflöde med enheten som avsändare.
    AnimatePing(NodeId),
    /// Fråga AI-assistenten om enheten.
    AskAi(NodeId),
    /// Öppna ett skal i containern (`docker exec`) i ett terminalfönster.
    ContainerConsole(NodeId),
    /// Visa containerns logg.
    ContainerLogs(NodeId),
    /// Öppna Feltest med det här felet valt.
    Faulttest(crate::faulttest::Fault),
    /// Öppna "Vad händer om?" med den här delen vald.
    WhatIf(crate::vadhanderom::Item),
}

const ZOOM_MIN: f32 = 0.3;
const ZOOM_MAX: f32 = 3.0;
/// Ikonens sida i världskoordinater.
const ICON: f32 = 52.0;
const NEUTRAL: Color32 = Color32::from_rgb(120, 126, 138);
const GREEN: Color32 = Color32::from_rgb(80, 200, 110);
const RED: Color32 = Color32::from_rgb(230, 75, 75);
const YELLOW: Color32 = Color32::from_rgb(245, 200, 50);

/// Omvandling mellan världs- och skärmkoordinater.
#[derive(Clone, Copy)]
struct Xf {
    origin: Pos2,
    offset: Vec2,
    zoom: f32,
}

impl Xf {
    fn new(rect: Rect, state: &CanvasState) -> Xf {
        Xf {
            origin: rect.min,
            offset: state.offset,
            zoom: state.zoom,
        }
    }
    fn to_screen(self, w: Pos2) -> Pos2 {
        self.origin + self.offset + w.to_vec2() * self.zoom
    }
    fn to_world(self, s: Pos2) -> Pos2 {
        ((s - self.origin - self.offset) / self.zoom).to_pos2()
    }
    fn node_rect(self, pos: [f32; 2]) -> Rect {
        Rect::from_center_size(
            self.to_screen(pos2(pos[0], pos[1])),
            Vec2::splat(ICON * self.zoom),
        )
    }
}

/// Avstånd från punkten `p` till sträckan `a`–`b`.
fn dist_to_segment(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len2 = ab.length_sq();
    if len2 <= f32::EPSILON {
        return p.distance(a);
    }
    let t = ((p - a).dot(ab) / len2).clamp(0.0, 1.0);
    p.distance(a + ab * t)
}

fn kind_color(kind: NodeKind, theme: Theme) -> Color32 {
    overview_win::kind_color(kind, theme)
}

/// En kurva som en polylinje med ackumulerad längd.
struct Poly {
    pts: Vec<Pos2>,
    cum: Vec<f32>,
}

impl Poly {
    fn new(pts: Vec<Pos2>) -> Poly {
        let mut cum = vec![0.0];
        for w in pts.windows(2) {
            cum.push(cum.last().copied().unwrap_or(0.0) + w[0].distance(w[1]));
        }
        Poly { pts, cum }
    }

    fn len(&self) -> f32 {
        self.cum.last().copied().unwrap_or(0.0)
    }

    /// Punkt och riktning (normaliserad) på avståndet `d` från början.
    fn at(&self, d: f32) -> (Pos2, Vec2) {
        let d = d.clamp(0.0, self.len());
        let i = self.cum.partition_point(|&c| c < d).clamp(1, self.pts.len() - 1);
        let (p0, p1) = (self.pts[i - 1], self.pts[i]);
        let seg = self.cum[i] - self.cum[i - 1];
        let t = if seg > 0.0 {
            (d - self.cum[i - 1]) / seg
        } else {
            0.0
        };
        let dir = (p1 - p0).normalized();
        (
            p0 + (p1 - p0) * t,
            if dir.is_finite() { dir } else { vec2(1.0, 0.0) },
        )
    }

    /// Punkt och riktning *ut från* ändan: från början (`from_a`) eller slutet.
    fn end_point(&self, from_a: bool, d: f32) -> (Pos2, Vec2) {
        if from_a {
            self.at(d)
        } else {
            let (p, dir) = self.at(self.len() - d);
            (p, -dir)
        }
    }

    fn dist(&self, p: Pos2) -> f32 {
        self.pts
            .windows(2)
            .map(|w| dist_to_segment(p, w[0], w[1]))
            .fold(f32::MAX, f32::min)
    }
}

/// Andragradskurva (Bézier) som polylinje.
fn bezier(p0: Pos2, c: Pos2, p1: Pos2) -> Vec<Pos2> {
    const N: usize = 28;
    (0..=N)
        .map(|i| {
            let t = i as f32 / N as f32;
            let u = 1.0 - t;
            pos2(
                u * u * p0.x + 2.0 * u * t * c.x + t * t * p1.x,
                u * u * p0.y + 2.0 * u * t * c.y + t * t * p1.y,
            )
        })
        .collect()
}

fn node_screen(topo: &Topology, xf: Xf, id: NodeId) -> Option<Pos2> {
    topo.node(id).map(|n| xf.to_screen(pos2(n.pos[0], n.pos[1])))
}

fn same_pair(l: &crate::model::Link, a: NodeId, b: NodeId) -> bool {
    (l.a.node == a && l.b.node == b) || (l.a.node == b && l.b.node == a)
}

/// Sidoförskjutning (världskoordinater) för en kabel bland kablarna mellan samma två enheter.
fn cable_offset(topo: &Topology, l: &crate::model::Link) -> f32 {
    let same: Vec<_> = topo
        .links
        .iter()
        .filter(|o| same_pair(o, l.a.node, l.b.node))
        .collect();
    let idx = same.iter().position(|o| o.id == l.id).unwrap_or(0);
    (idx as f32 - (same.len() as f32 - 1.0) / 2.0) * 60.0
}

/// Kurva från `na` till `nb`, böjd `off` (världskoordinater) åt sidan. Samma
/// sida för samma par oavsett riktning, så att parallella kurvor skiljs åt.
fn pair_poly(topo: &Topology, xf: Xf, na: NodeId, nb: NodeId, off: f32) -> Option<Poly> {
    let (pa, pb) = (node_screen(topo, xf, na)?, node_screen(topo, xf, nb)?);
    let flip = na > nb;
    let (lo, hi) = if flip { (pb, pa) } else { (pa, pb) };
    let d = hi - lo;
    let len = d.length();
    let mut pts = if off == 0.0 || len < 1.0 {
        vec![lo, hi]
    } else {
        let normal = vec2(-d.y, d.x) / len;
        bezier(lo, lo + d * 0.5 + normal * off * xf.zoom * 2.0, hi)
    };
    if flip {
        pts.reverse();
    }
    Some(Poly::new(pts))
}

fn link_poly(topo: &Topology, xf: Xf, l: &crate::model::Link) -> Option<Poly> {
    pair_poly(topo, xf, l.a.node, l.b.node, cable_offset(topo, l))
}

/// Vad som är under en skärmposition.
fn hit_test(topo: &Topology, xf: &Xf, pos: Pos2) -> Selection {
    for n in topo.nodes.iter().rev() {
        if xf.node_rect(n.pos).contains(pos) {
            return Selection::Node(n.id);
        }
    }
    let mut best: Option<(f32, LinkId)> = None;
    for l in &topo.links {
        let Some(poly) = link_poly(topo, *xf, l) else {
            continue;
        };
        let d = poly.dist(pos);
        if d < 6.0 && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, l.id));
        }
    }
    best.map_or(Selection::None, |(_, id)| Selection::Link(id))
}

/// VXLAN-tunnlar: matchade par (nod, nod, VNI) och omatchade (nod, VNI).
type VxlanSplit = (Vec<(NodeId, NodeId, u32)>, Vec<(NodeId, u32)>);

fn vxlan_pairs(topo: &Topology) -> VxlanSplit {
    let mut tuns: Vec<(NodeId, &crate::model::Vxlan)> = Vec::new();
    for n in &topo.nodes {
        if n.kind == NodeKind::Host {
            tuns.extend(n.ns.vxlans.iter().map(|v| (n.id, v)));
        }
        if n.kind.is_switch() {
            tuns.extend(n.switch.vxlans.iter().map(|v| (n.id, v)));
        }
    }
    let mut matched = vec![false; tuns.len()];
    let mut pairs = Vec::new();
    for i in 0..tuns.len() {
        if matched[i] {
            continue;
        }
        let (na, a) = tuns[i];
        let found = (i + 1..tuns.len()).find(|&j| {
            let (nb, b) = tuns[j];
            !matched[j]
                && nb != na
                && !a.local.is_empty()
                && !a.remote.is_empty()
                && a.local == b.remote
                && a.remote == b.local
                && a.vni == b.vni
        });
        if let Some(j) = found {
            matched[i] = true;
            matched[j] = true;
            pairs.push((na, tuns[j].0, a.vni));
        }
    }
    let rest = tuns
        .iter()
        .zip(&matched)
        .filter(|(_, m)| !**m)
        .map(|((n, v), _)| (*n, v.vni))
        .collect();
    (pairs, rest)
}

/// Bakgrund och textfärg för etikettpiller: mörk pill i mörkt tema, ljus pill med mörk text i
/// Ljust och svart pill med vit text i Hög kontrast.
fn pill_colors(theme: Theme, text: Color32) -> (Color32, Color32) {
    match theme {
        Theme::Mörkt => (Color32::from_rgb(30, 40, 56), text),
        Theme::Ljust => (
            Color32::from_white_alpha(235),
            Color32::from_rgb(
                (text.r() as f32 * 0.45) as u8,
                (text.g() as f32 * 0.45) as u8,
                (text.b() as f32 * 0.45) as u8,
            ),
        ),
        Theme::HögKontrast => (Color32::BLACK, Color32::WHITE),
    }
}

fn pill(painter: &Painter, theme: Theme, centre: Pos2, text: String, font: FontId, color: Color32) -> Rect {
    let (bg, fg) = pill_colors(theme, color);
    let g = painter.layout_no_wrap(text, font, fg);
    let rect = Rect::from_center_size(centre, g.size() + vec2(8.0, 3.0));
    painter.rect_filled(rect, CornerRadius::same(5), bg);
    if theme != Theme::HögKontrast {
        painter.rect_stroke(
            rect,
            CornerRadius::same(5),
            Stroke::new(
                1.0,
                if theme.is_dark() {
                    Color32::from_rgb(53, 68, 87)
                } else {
                    Color32::from_gray(190)
                },
            ),
            StrokeKind::Inside,
        );
    }
    painter.galley(centre - g.size() / 2.0, g, fg);
    rect
}

/// En port som spanning tree har spärrat.
const BLOCKED: Color32 = Color32::from_rgb(240, 160, 40);

#[derive(Clone, Copy, PartialEq)]
enum Oper {
    Up,
    Down,
    Unknown,
}

/// Läget för gränssnittet vid änden `ep` (för VM/kort: den andra ändens).
fn end_oper(
    topo: &Topology,
    live: &LiveView<'_>,
    ep: &crate::model::Endpoint,
    peer: &crate::model::Endpoint,
) -> Oper {
    if !live.applied {
        return Oper::Unknown;
    }
    let Some(pl) = topo.placement(ep, peer).or_else(|| topo.placement(peer, ep)) else {
        return Oper::Unknown;
    };
    match live.status.get(&(pl.ns, pl.ifname)) {
        None => Oper::Unknown,
        Some(s) if s.operstate == "UP" || (s.operstate == "UNKNOWN" && s.admin_up) => Oper::Up,
        Some(_) => Oper::Down,
    }
}

fn oper_color(o: Oper) -> Color32 {
    match o {
        Oper::Up => GREEN,
        Oper::Down => RED,
        Oper::Unknown => NEUTRAL,
    }
}

/// Text vid kabelns ände: (namn och adress/undergränssnitt, VLAN).
fn end_label(
    topo: &Topology,
    ep: &crate::model::Endpoint,
    peer: &crate::model::Endpoint,
) -> Option<(String, Option<String>)> {
    let pl = topo.placement(ep, peer)?;
    let mut main = pl.ifname;
    if !ep.iface.vlans.is_empty() {
        let vids = ep
            .iface
            .vlans
            .iter()
            .map(|v| v.vid.to_string())
            .collect::<Vec<_>>()
            .join(",");
        main = if main == "trunk" {
            format!("trunk · {vids}")
        } else {
            format!("{main}  trunk · {vids}")
        };
    } else if let Some(a) = ep.iface.addrs.first() {
        main = format!("{main}  {a}");
    }
    let kind = topo.node(ep.node)?.kind;
    let vlan = match (&ep.iface.vlan, kind) {
        (crate::model::VlanMode::Access(v), k) if k.is_switch() => Some(v.to_string()),
        (crate::model::VlanMode::Trunk(vs), k) if k.is_switch() && !vs.is_empty() => {
            let native = ep.iface.native_vlan.map(|n| format!(" n{n}")).unwrap_or_default();
            Some(trf(format!(
                "T:{}{native}",
                vs.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
            )))
        }
        // I Open vSwitch betyder ingen inställning trunk för alla VLAN.
        (crate::model::VlanMode::None, NodeKind::OvsSwitch) => Some("trunk".to_string()),
        _ => None,
    };
    Some((main, vlan))
}

fn node_problems<'a>(topo: &Topology, live: &LiveView<'a>, id: NodeId) -> Vec<&'a Problem> {
    live.problems
        .iter()
        .filter(|p| {
            p.node == Some(id)
                || p.link
                    .is_some_and(|l| topo.link(l).is_some_and(|l| l.a.node == id || l.b.node == id))
        })
        .collect()
}

fn link_problems<'a>(live: &LiveView<'a>, id: LinkId) -> Vec<&'a Problem> {
    live.problems.iter().filter(|p| p.link == Some(id)).collect()
}

fn sev_color(sev: Severity) -> Color32 {
    if sev == Severity::Error { RED } else { YELLOW }
}

fn worst(ps: &[&Problem]) -> Option<Severity> {
    ps.iter().map(|p| p.severity).min()
}

/// Dragläge som överlever mellan bildrutor.
#[derive(Clone, Copy)]
enum DragMode {
    None,
    Pan,
    Node(NodeId),
}

fn menu_item(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
    let r = ui.add_enabled(enabled, egui::Button::new(label));
    let r = if enabled {
        r
    } else {
        r.on_disabled_hover_text(tr("Bygg nätet först"))
    };
    if r.clicked() {
        ui.close();
        true
    } else {
        false
    }
}

/// Zooma runt en punkt som ska ligga kvar på samma plats på skärmen.
pub fn zoom_at(state: &mut CanvasState, view: Rect, at: Pos2, factor: f32) {
    let w = Xf::new(view, state).to_world(at);
    state.zoom = (state.zoom * factor).clamp(ZOOM_MIN, ZOOM_MAX);
    state.offset = at - view.min - w.to_vec2() * state.zoom;
}

/// Undvik att samla etiketter utanför bilden längs kanten. En för stor
/// etikett får klippas av ritytan, aldrig ge omvända gränser till clamp.
fn label_center(view: Rect, label: Rect) -> Option<Pos2> {
    if !view.intersects(label) {
        return None;
    }
    let half = label.size().min(view.size()) * 0.5;
    let bounds = view.shrink2(half);
    Some(label.center().max(bounds.min).min(bounds.max))
}

/// Ritar och hanterar ritytan. Fyller hela `ui`.
pub fn show(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    state: &mut CanvasState,
    live: &LiveView<'_>,
) -> Vec<CanvasAction> {
    let mut actions = Vec::new();
    let size = ui.available_size().max(Vec2::splat(50.0));
    let (rect, response) = ui.allocate_exact_size(size, Sense::click_and_drag());
    let painter = ui.painter_at(rect);
    let drag_id = response.id.with("drag");
    let ctx_id = response.id.with("ctx");

    // Zoom runt markören.
    if let Some(hp) = response.hover_pos() {
        let (scroll, zd) = ui.input(|i| (i.smooth_scroll_delta.y, i.zoom_delta()));
        let factor = zd * (scroll * 0.0015).exp();
        if (factor - 1.0).abs() > 1e-4 {
            zoom_at(state, rect, hp, factor);
        }
    }

    // Dra: panorera eller flytta enhet.
    if response.drag_started() {
        let origin = ui.input(|i| i.pointer.press_origin());
        let mode = if response.drag_started_by(PointerButton::Middle) {
            DragMode::Pan
        } else if response.drag_started_by(PointerButton::Primary) {
            match origin.map(|o| hit_test(topo, &Xf::new(rect, state), o)) {
                Some(Selection::Node(id)) if state.tool == Tool::Select && !state.read_only => {
                    state.selection = Selection::Node(id);
                    DragMode::Node(id)
                }
                _ => DragMode::Pan,
            }
        } else {
            DragMode::None
        };
        ui.data_mut(|d| d.insert_temp(drag_id, mode));
    }
    let mode = ui
        .data(|d| d.get_temp::<DragMode>(drag_id))
        .unwrap_or(DragMode::None);
    if response.dragged() {
        let delta = response.drag_delta();
        match mode {
            DragMode::Pan => state.offset += delta,
            DragMode::Node(id) => {
                if let Some(n) = topo.node_mut(id) {
                    n.pos[0] += delta.x / state.zoom;
                    n.pos[1] += delta.y / state.zoom;
                }
            }
            DragMode::None => {}
        }
    }
    if response.drag_stopped() {
        if matches!(mode, DragMode::Node(_)) {
            actions.push(CanvasAction::Changed);
        }
        ui.data_mut(|d| d.insert_temp(drag_id, DragMode::None));
    }

    // Klick.
    let xf = Xf::new(rect, state);
    if response.clicked()
        && let Some(pos) = response.interact_pointer_pos()
    {
        let hit = hit_test(topo, &xf, pos);
        match state.tool {
            Tool::Select => state.selection = hit,
            Tool::Place(kind) => {
                let w = xf.to_world(pos);
                let id = topo.add_node(kind, [w.x, w.y]);
                state.selection = Selection::Node(id);
                if !ui.input(|i| i.modifiers.shift) {
                    state.tool = Tool::Select;
                }
                actions.push(CanvasAction::Changed);
            }
            Tool::PlaceAppliance(appliance) => {
                let w = xf.to_world(pos);
                let id = topo.add_appliance(appliance, [w.x, w.y]);
                state.selection = Selection::Node(id);
                if !ui.input(|i| i.modifiers.shift) {
                    state.tool = Tool::Select;
                }
                actions.push(CanvasAction::Changed);
            }
            Tool::Cable => match (hit, state.cable_from) {
                (Selection::Node(id), None) => state.cable_from = Some(id),
                (Selection::Node(b), Some(a)) if a != b => {
                    let l = topo.add_link(a, b);
                    state.selection = Selection::Link(l);
                    state.cable_from = None;
                    actions.push(CanvasAction::Changed);
                }
                (Selection::Node(_), Some(_)) => {}
                _ => state.cable_from = None,
            },
        }
    }
    if response.double_clicked()
        && state.tool == Tool::Select
        && let Some(pos) = response.interact_pointer_pos()
        && let Selection::Node(id) = hit_test(topo, &xf, pos)
    {
        actions.push(CanvasAction::OpenConsole(id));
    }

    // Tangenter.
    let pointer_in = !state.read_only && ui.rect_contains_pointer(rect);
    let no_focus = ui.ctx().memory(|m| m.focused().is_none());
    if pointer_in && no_focus && !ui.ctx().memory(|m| m.top_modal_layer().is_some()) {
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            if state.cable_from.is_some() {
                state.cable_from = None;
            } else {
                state.tool = Tool::Select;
            }
        }
        if ui.input(|i| i.key_pressed(egui::Key::Delete) || i.key_pressed(egui::Key::Backspace)) {
            delete_selection(topo, state, &mut actions);
        }
    }

    // Högerklicksmeny.
    if response.secondary_clicked()
        && !state.read_only
        && let Some(pos) = response.interact_pointer_pos()
    {
        let hit = hit_test(topo, &xf, pos);
        if hit != Selection::None {
            state.selection = hit;
        }
        ui.data_mut(|d| d.insert_temp(ctx_id, hit));
    }
    let ctx_target = ui
        .data(|d| d.get_temp::<Selection>(ctx_id))
        .filter(|_| !state.read_only)
        .unwrap_or(Selection::None);
    match ctx_target {
        Selection::Node(id) if topo.node(id).is_some() => {
            let kind = topo.node(id).map(|n| n.kind);
            response.context_menu(|ui| {
                let on = live.applied;
                if menu_item(ui, tr("Konsol"), on) {
                    actions.push(CanvasAction::OpenConsole(id));
                }
                if kind.is_some_and(crate::ios::has_cli) && menu_item(ui, tr("Kommandorad"), true) {
                    actions.push(CanvasAction::Kommandorad(id));
                }
                if menu_item(ui, tr("Öppna terminal"), on) {
                    actions.push(CanvasAction::OpenTerminal(id));
                }
                if menu_item(ui, tr("Pinga härifrån…"), on) {
                    actions.push(CanvasAction::Ping(id));
                }
                if topo.node(id).is_some_and(|n| n.netns().is_some())
                    && menu_item(ui, tr("Mät hastighet härifrån…"), on)
                {
                    actions.push(CanvasAction::Speedtest(id));
                }
                if menu_item(ui, tr("Följ vägen härifrån…"), true) {
                    actions.push(CanvasAction::FollowPath(id));
                }
                if menu_item(ui, tr("Animera en ping härifrån…"), true) {
                    actions.push(CanvasAction::AnimatePing(id));
                }
                if menu_item(ui, tr("Fråga AI:n"), true) {
                    actions.push(CanvasAction::AskAi(id));
                }
                let off = match kind {
                    Some(k) if k.is_switch() => Some(crate::faulttest::Fault::Switch(id)),
                    Some(NodeKind::Router) => Some(crate::faulttest::Fault::Router(id)),
                    _ => None,
                };
                if menu_item(ui, tr("Vad händer om den försvinner?"), true) {
                    actions.push(CanvasAction::WhatIf(crate::vadhanderom::Item::Node(id)));
                }
                if let Some(f) = off
                    && menu_item(ui, tr("Feltest: stäng av…"), true)
                {
                    actions.push(CanvasAction::Faulttest(f));
                }
                if kind == Some(NodeKind::Vm) && menu_item(ui, tr("Starta VM"), on) {
                    actions.push(CanvasAction::StartVm(id));
                }
                if kind == Some(NodeKind::Container) {
                    if menu_item(ui, tr("Öppna konsol i containern"), on) {
                        actions.push(CanvasAction::ContainerConsole(id));
                    }
                    if menu_item(ui, tr("Visa loggar"), on) {
                        actions.push(CanvasAction::ContainerLogs(id));
                    }
                }
                ui.separator();
                if menu_item(ui, tr("Ta bort"), true) {
                    topo.remove_node(id);
                    if state.selection == Selection::Node(id) {
                        state.selection = Selection::None;
                    }
                    if state.cable_from == Some(id) {
                        state.cable_from = None;
                    }
                    actions.push(CanvasAction::Changed);
                }
            });
        }
        Selection::Link(id) if topo.link(id).is_some() => {
            let ends: Vec<(NodeId, String)> = topo
                .link(id)
                .map(|l| {
                    [l.a.node, l.b.node]
                        .into_iter()
                        .filter_map(|n| {
                            topo.node(n)
                                .filter(|n| !n.kind.is_single_iface())
                                .map(|n| (n.id, n.name.clone()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            response.context_menu(|ui| {
                for (at, name) in &ends {
                    if menu_item(ui, &trf(format!("Fånga trafik vid {name}")), live.applied) {
                        actions.push(CanvasAction::Capture { link: id, at: *at });
                    }
                    if menu_item(ui, &trf(format!("Öppna i Wireshark vid {name}")), live.applied) {
                        actions.push(CanvasAction::Wireshark { link: id, at: *at });
                    }
                    if menu_item(ui, &trf(format!("Fånga till PCAP-fil vid {name}…")), live.applied) {
                        actions.push(CanvasAction::CapturePcap { link: id, at: *at });
                    }
                }
                if !ends.is_empty() {
                    ui.separator();
                }
                if menu_item(ui, tr("Vad händer om den försvinner?"), true) {
                    actions.push(CanvasAction::WhatIf(crate::vadhanderom::Item::Cable(id)));
                }
                if menu_item(ui, tr("Feltest: dra ur kabeln…"), true) {
                    actions.push(CanvasAction::Faulttest(crate::faulttest::Fault::Cable(id)));
                }
                if menu_item(ui, tr("Ta bort kabel"), true) {
                    topo.remove_link(id);
                    if state.selection == Selection::Link(id) {
                        state.selection = Selection::None;
                    }
                    actions.push(CanvasAction::Changed);
                }
            });
        }
        _ => {}
    }

    // Se till att markeringen inte pekar på något borttaget.
    match state.selection {
        Selection::Node(id) if topo.node(id).is_none() => state.selection = Selection::None,
        Selection::Link(id) if topo.link(id).is_none() => state.selection = Selection::None,
        _ => {}
    }
    if state.cable_from.is_some_and(|id| topo.node(id).is_none()) {
        state.cable_from = None;
    }

    // Ritning.
    let xf = Xf::new(rect, state);
    let theme = state.theme;
    let accent = ui.visuals().hyperlink_color;
    let time = ui.input(|i| i.time);
    let hover = response.hover_pos().filter(|_| !response.context_menu_opened());
    paint_background(&painter, rect, &xf, theme);

    let z = xf.zoom;
    let xfc = xf;
    let polys: Vec<Option<Poly>> = topo.links.iter().map(|l| link_poly(topo, xfc, l)).collect();
    let applied_anim = if live.applied { time as f32 * 18.0 } else { 0.0 };
    let purple = Color32::from_rgb(190, 120, 255);

    // Nät och VLAN som hullar bakom allt annat.
    if state.show_groups {
        paint_groups(&painter, topo, xfc, live.groups, rect, state.show_vlans, theme);
    }

    // Kabelstreck.
    for (l, poly) in topo.links.iter().zip(&polys) {
        let Some(poly) = poly else { continue };
        let oa = end_oper(topo, live, &l.a, &l.b);
        let ob = end_oper(topo, live, &l.b, &l.a);
        let color = if !live.applied {
            theme.link_color()
        } else if oa == Oper::Up && ob == Oper::Up {
            Color32::from_rgb(70, 170, 100)
        } else if oa == Oper::Down || ob == Oper::Down {
            Color32::from_rgb(190, 90, 90)
        } else {
            NEUTRAL
        };
        let selected = state.selection == Selection::Link(l.id);
        let probs = link_problems(live, l.id);
        let width = if selected { 4.0 } else { 2.5 } * z.clamp(0.6, 1.5);
        if let Some(sev) = worst(&probs) {
            painter.extend(Shape::dashed_line(
                &poly.pts,
                Stroke::new(width, sev_color(sev)),
                8.0 * z.max(0.6),
                5.0 * z.max(0.6),
            ));
        } else if let Some(cloud) = [l.a.node, l.b.node]
            .iter()
            .find_map(|&n| topo.node(n).map(|n| n.kind).filter(|k| k.is_cloud()))
        {
            // Tunnel till molnet: streckad, i Azures blå eller AWS orange färg.
            let blue = if cloud == NodeKind::Aws {
                Color32::from_rgb(232, 120, 40)
            } else {
                Color32::from_rgb(0, 137, 214)
            };
            painter.extend(Shape::dashed_line(
                &poly.pts,
                Stroke::new(width, if selected { accent } else { blue }),
                9.0 * z.max(0.6),
                5.0 * z.max(0.6),
            ));
        } else if l.is_radio() {
            // Trådlöst: prickad linje.
            painter.extend(Shape::dashed_line(
                &poly.pts,
                Stroke::new(width, if selected { accent } else { color }),
                2.0 * z.max(0.6),
                6.0 * z.max(0.6),
            ));
        } else if crate::vpn::link_is_tunnel(topo, l) {
            // Kabeln mellan två VPN-gateways är tunneln: streckad och lila.
            let tunnel = Color32::from_rgb(150, 110, 220);
            painter.extend(Shape::dashed_line(
                &poly.pts,
                Stroke::new(width, if selected { accent } else { tunnel }),
                8.0 * z.max(0.6),
                5.0 * z.max(0.6),
            ));
        } else {
            painter.add(Shape::line(
                poly.pts.clone(),
                Stroke::new(width, if selected { accent } else { color }),
            ));
        }
        if selected && !probs.is_empty() {
            painter.add(Shape::line(poly.pts.clone(), Stroke::new(1.0, accent)));
        }
        let act = live.activity.get(&l.id).copied().unwrap_or(0.0).clamp(0.0, 1.0);
        if act > 0.0 {
            let glow = Color32::from_rgb(255, 225, 60);
            painter.add(Shape::line(
                poly.pts.clone(),
                Stroke::new(
                    (7.0 + 6.0 * act) * z.clamp(0.6, 1.5),
                    glow.gamma_multiply(0.25 * act),
                ),
            ));
            painter.add(Shape::line(
                poly.pts.clone(),
                Stroke::new(
                    (2.5 + 2.0 * act) * z.clamp(0.6, 1.5),
                    glow.gamma_multiply(0.4 + 0.6 * act),
                ),
            ));
            let t = ((time * 0.9 + l.id as f64 * 0.37).fract()) as f32;
            painter.circle_filled(
                poly.at(t * poly.len()).0,
                (4.0 * z).max(2.5),
                Color32::from_rgb(255, 245, 160),
            );
        }
    }

    // Kabelegenskaper som en liten etikett mitt på kabeln, och bondets läge
    // mitt emellan kablarna som ingår i det.
    let middle = |poly: &Poly| poly.at(poly.len() / 2.0).0;
    let mut cable_labels: Vec<(Pos2, String)> = Vec::new();
    if z >= 0.45 {
        for (l, poly) in topo.links.iter().zip(&polys) {
            if let (Some(poly), Some(n)) = (poly, l.netem_active()) {
                cable_labels.push((middle(poly), trl(&n.label()).into_owned()));
            }
        }
        for (l, poly) in topo.links.iter().zip(&polys) {
            if let (Some(poly), Some(note)) = (poly, state.link_notes.get(&l.id)) {
                cable_labels.push((middle(poly), note.clone()));
            }
        }
        for g in crate::bond::groups(topo) {
            let at: Vec<Pos2> = topo
                .links
                .iter()
                .zip(&polys)
                .filter(|(l, _)| g.links.contains(&l.id))
                .filter_map(|(_, poly)| poly.as_ref().map(middle))
                .collect();
            let mut text = tr(g.mode.label()).to_string();
            let mut at = at;
            if g.second.is_some() {
                // Mot två switchar: en linje tvärs över kablarna visar att de hör
                // ihop. Mitt på kablarna skymmer den inte enhetens namn.
                text.push_str(tr(", två switchar"));
                at = topo
                    .links
                    .iter()
                    .zip(&polys)
                    .filter(|(l, _)| g.links.contains(&l.id))
                    .filter_map(|(_, poly)| poly.as_ref().map(|p| p.at(p.len() * 0.5).0))
                    .collect();
                at.sort_by(|a, b| {
                    (a.x, a.y)
                        .partial_cmp(&(b.x, b.y))
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
                painter.add(Shape::line(
                    at.clone(),
                    Stroke::new((2.0 * z).clamp(1.0, 3.0), ui.visuals().weak_text_color()),
                ));
            }
            if !at.is_empty() {
                let sum = at.iter().fold(Vec2::ZERO, |s, p| s + p.to_vec2());
                cable_labels.push(((sum / at.len() as f32).to_pos2(), text));
            }
        }
    }

    // Tunnlar (VXLAN och GRE) under enheterna.
    let (vx_pairs, vx_rest) = vxlan_pairs(topo);
    let overlays: Vec<(NodeId, NodeId, String)> = vx_pairs
        .iter()
        .map(|&(a, b, vni)| (a, b, trf(format!("VXLAN {vni}"))))
        .chain(crate::gre::overlays(topo))
        .chain(crate::k8s::overlays(topo))
        .collect();
    let mut vx_labels: Vec<(Pos2, String)> = Vec::new();
    for (i, (na, nb, label)) in overlays.iter().enumerate() {
        let (na, nb) = (*na, *nb);
        let before = overlays[..i]
            .iter()
            .filter(|&&(a, b, _)| (a == na && b == nb) || (a == nb && b == na))
            .count();
        let cables = topo.links.iter().filter(|l| same_pair(l, na, nb)).count();
        let base = if cables == 0 {
            0.0
        } else {
            (cables as f32 - 1.0) / 2.0 * 60.0 + 60.0
        };
        // Böj undan om tunneln annars går rakt genom en annan enhet.
        let others: Vec<Rect> = topo
            .nodes
            .iter()
            .filter(|n| n.id != na && n.id != nb)
            .map(|n| {
                let r = xf.node_rect(n.pos);
                Rect::from_min_max(
                    pos2(r.center().x - 46.0 * z, r.min.y - 2.0 * z),
                    pos2(r.center().x + 46.0 * z, r.max.y + 40.0 * z),
                )
            })
            .collect();
        let mut poly = None;
        for k in [0.0f32, 1.0, -1.0, 2.0, -2.0] {
            let Some(c) = pair_poly(topo, xfc, na, nb, base + 60.0 * (before as f32 + k)) else {
                break;
            };
            let clear = !(1..40).any(|i| {
                let p = c.at(c.len() * i as f32 / 40.0).0;
                others.iter().any(|r| r.contains(p))
            });
            poly = Some(c);
            if clear {
                break;
            }
        }
        let Some(poly) = poly else { continue };
        painter.extend(Shape::dashed_line_with_offset(
            &poly.pts,
            Stroke::new((2.5 * z).clamp(1.5, 4.0), purple.gamma_multiply(0.85)),
            &[9.0 * z.max(0.6)],
            &[6.0 * z.max(0.6)],
            // Positiv förskjutning inom en period: egui ritar fel med negativ.
            {
                let period = 15.0 * z.max(0.6);
                period - applied_anim.rem_euclid(period)
            },
        ));
        vx_labels.push((poly.at(poly.len() / 2.0).0, label.clone()));
    }

    // Vägen från Felsök nätet: gröna kablar fram till stoppet, rött där det tar slut.
    if let Some(tr) = live.trace {
        let stop = match tr.outcome {
            crate::pathtrace::Outcome::Stopped { at } => Some(at),
            _ => None,
        };
        let stop_link = tr.findings.first().and_then(|f| f.link);
        let pulse = (0.65 + 0.35 * (time as f32 * 4.0).sin()).clamp(0.3, 1.0);
        for h in &tr.hops {
            let bad_hop = stop == Some(h.node) && tr.hops.last().map(|l| l.node) == Some(h.node);
            for lid in &h.links {
                let Some(i) = topo.links.iter().position(|l| l.id == *lid) else {
                    continue;
                };
                let Some(poly) = &polys[i] else { continue };
                let red = bad_hop || stop_link == Some(*lid);
                let col = if red { RED } else { GREEN };
                painter.add(Shape::line(
                    poly.pts.clone(),
                    Stroke::new((9.0 * z).clamp(5.0, 12.0), col.gamma_multiply(0.22 * pulse)),
                ));
                painter.add(Shape::line(
                    poly.pts.clone(),
                    Stroke::new((3.5 * z).clamp(2.0, 5.0), col),
                ));
            }
        }
    }

    k8s_overlay(&painter, topo, state, &xf, accent);

    // Enheter.
    let backdrop = theme.canvas_bg();
    let name_col = if theme.is_dark() {
        Color32::from_gray(240)
    } else {
        Color32::from_gray(20)
    };
    let mut blocks: Vec<Rect> = Vec::new();
    let mut names = Vec::new();
    let mut captions = HashMap::new();
    for n in &topo.nodes {
        let r = xf.node_rect(n.pos);
        blocks.push(Rect::from_min_max(
            pos2(r.center().x - 46.0 * z, r.min.y - 2.0 * z),
            pos2(r.center().x + 46.0 * z, r.max.y + 40.0 * z),
        ));
        let selected = state.selection == Selection::Node(n.id);
        let cable_hot = state.tool == Tool::Cable
            && (state.cable_from == Some(n.id) || hover.is_some_and(|h| r.contains(h)));
        let color = kind_color(n.kind, theme);
        let radius = (10.0 * z).clamp(3.0, 20.0);
        let active = selected || cable_hot;
        let border = if active {
            Stroke::new(2.0, accent)
        } else {
            Stroke::new(1.0, color.gamma_multiply(0.52))
        };
        painter.rect_filled(r, radius, backdrop);
        painter.rect(
            r,
            radius,
            color.gamma_multiply(if active { 0.18 } else { 0.08 }),
            border,
            StrokeKind::Inside,
        );
        let icon = r.shrink(5.0 * z);
        let in_root = n.kind == NodeKind::Host && n.ns.in_root;
        if n.appliance != Appliance::None {
            paint_appliance_icon(&painter, icon, n.appliance, color);
        } else {
            paint_icon_variant(&painter, icon, n.kind, color, in_root);
        }
        if z >= 0.45 {
            let fs = (13.5 * z).clamp(11.0, 18.0);
            let p = pos2(r.center().x, r.max.y + 3.0 * z);
            let name = painter.layout_no_wrap(n.name.clone(), FontId::proportional(fs), name_col);
            let name_rect = Rect::from_min_size(p - vec2(name.size().x * 0.5, 0.0), name.size());
            names.push((name_rect, name));
            let mut caption = name_rect.expand2(vec2(3.0, 0.0));
            let sub_font = FontId::proportional((fs * 0.82).max(10.0));
            let sub_pos = pos2(r.center().x, name_rect.max.y + 1.0);
            let sub = if in_root {
                Some(tr("(datorn)"))
            } else if n.netns().is_some() {
                topo.links_of(n.id)
                    .find_map(|l| l.ends_for(n.id).and_then(|(e, _)| e.iface.addrs.first()))
                    .map(String::as_str)
            } else {
                None
            };
            if let Some(sub) = sub {
                let col = ui.visuals().weak_text_color();
                let g = painter.layout_no_wrap(sub.to_owned(), sub_font, col);
                let pos = sub_pos - vec2(g.size().x * 0.5, 0.0);
                let bg = Rect::from_min_size(pos, g.size()).expand2(vec2(3.0, 1.0));
                painter.rect_filled(bg, 3, backdrop);
                painter.galley(pos, g, col);
                caption = caption.union(bg);
            }
            blocks.push(caption);
            captions.insert(n.id, caption);
        }
        super::machines_win::paint_tag(&painter, r, z, topo, n, &state.unreachable);
        if n.kind == NodeKind::Container {
            if n.container.existing {
                // En befintlig container: streckad ram, så den skiljs från en som Nätlabb skapar.
                let f = r.expand(1.0 * z);
                let pts = [
                    f.left_top(),
                    f.right_top(),
                    f.right_bottom(),
                    f.left_bottom(),
                    f.left_top(),
                ];
                painter.extend(Shape::dashed_line(
                    &pts,
                    Stroke::new(1.3, kind_color(n.kind, theme).gamma_multiply(0.8)),
                    5.0 * z,
                    4.0 * z,
                ));
            }
            let c = pos2(r.min.x + 9.0 * z, r.max.y - 5.0 * z);
            let bg = Rect::from_center_size(c, vec2(14.0 * z.max(0.6), 13.0 * z.max(0.6)));
            painter.rect_filled(bg, CornerRadius::same(3), kind_color(n.kind, theme));
            painter.text(
                bg.center(),
                Align2::CENTER_CENTER,
                n.container.engine.label().chars().next().unwrap_or('?'),
                FontId::proportional((10.0 * z).clamp(8.0, 13.0)),
                Color32::BLACK,
            );
        }
        if live.dhcp_servers.contains(&n.id) {
            let c = pos2(r.max.x - 14.0 * z, r.max.y - 2.0 * z);
            let bg = Rect::from_center_size(c, vec2(32.0 * z.max(0.6), 13.0 * z.max(0.6)));
            painter.rect_filled(bg, CornerRadius::same(4), Color32::from_rgb(60, 110, 190));
            painter.text(
                bg.center(),
                Align2::CENTER_CENTER,
                tr("DHCP"),
                FontId::proportional((10.0 * z).clamp(8.0, 13.0)),
                Color32::WHITE,
            );
        }
        if let Some(tr) = live.trace {
            let stopped_here = matches!(tr.outcome, crate::pathtrace::Outcome::Stopped { at } if at == n.id);
            if stopped_here {
                painter.rect_stroke(
                    r.expand(5.0 * z),
                    CornerRadius::same(9),
                    Stroke::new(3.0, RED),
                    StrokeKind::Middle,
                );
                let text = problem_label(
                    tr.findings
                        .iter()
                        .find(|f| f.node == Some(n.id))
                        .or(tr.findings.first())
                        .map(|f| f.problem),
                );
                let c = pos2(r.center().x, r.min.y - 12.0 * z);
                let w = text.chars().count() as f32 * 6.4 * z.max(0.7) + 12.0;
                let bg = Rect::from_center_size(c, vec2(w, 16.0 * z.max(0.7)));
                painter.rect_filled(bg, CornerRadius::same(4), RED);
                painter.text(
                    bg.center(),
                    Align2::CENTER_CENTER,
                    text,
                    FontId::proportional((11.0 * z).clamp(9.0, 14.0)),
                    Color32::WHITE,
                );
            }
            for (i, _) in tr.hops.iter().enumerate().filter(|(_, h)| h.node == n.id) {
                let c = pos2(r.min.x - 2.0 * z, r.min.y - 2.0 * z);
                let rad = (8.5 * z).clamp(7.0, 12.0);
                let col = if stopped_here { RED } else { GREEN };
                painter.circle_filled(c, rad, col);
                painter.text(
                    c,
                    Align2::CENTER_CENTER,
                    (i + 1).to_string(),
                    FontId::proportional((rad * 1.15).clamp(9.0, 14.0)),
                    Color32::BLACK,
                );
            }
        }
        if live.marked.contains(&n.id) {
            painter.rect_stroke(
                r.expand(7.0 * z),
                CornerRadius::same(10),
                Stroke::new(3.0, Color32::from_rgb(190, 80, 210)),
                StrokeKind::Middle,
            );
        }
        if live.running_vms.contains(&n.id) {
            let c = pos2(r.min.x + 12.0 * z, r.min.y + 2.0 * z);
            let bg = Rect::from_center_size(c, vec2(26.0 * z.max(0.6), 13.0 * z.max(0.6)));
            painter.rect_filled(bg, CornerRadius::same(4), Color32::from_rgb(40, 160, 70));
            painter.text(
                bg.center(),
                Align2::CENTER_CENTER,
                tr("kör"),
                FontId::proportional((10.0 * z).clamp(8.0, 13.0)),
                Color32::WHITE,
            );
        }
        if let Some(&up) = live.azure.get(&n.id) {
            let c = pos2(r.min.x + 22.0 * z, r.min.y + 2.0 * z);
            let bg = Rect::from_center_size(c, vec2(50.0 * z.max(0.6), 13.0 * z.max(0.6)));
            let (col, text) = if up {
                (Color32::from_rgb(40, 160, 70), tr("ansluten"))
            } else {
                (Color32::from_rgb(190, 80, 70), tr("ingen kontakt"))
            };
            let bg = if up {
                bg
            } else {
                bg.expand2(vec2(14.0 * z.max(0.6), 0.0))
            };
            painter.rect_filled(bg, CornerRadius::same(4), col);
            painter.text(
                bg.center(),
                Align2::CENTER_CENTER,
                text,
                FontId::proportional((10.0 * z).clamp(8.0, 13.0)),
                Color32::WHITE,
            );
        }
        let probs = node_problems(topo, live, n.id);
        if let Some(sev) = worst(&probs) {
            let c = pos2(r.max.x - 1.0 * z, r.min.y + 1.0 * z);
            painter.circle(
                c,
                (6.5 * z).max(4.0),
                sev_color(sev),
                Stroke::new(1.5, Color32::from_gray(20)),
            );
            painter.text(
                c,
                Align2::CENTER_CENTER,
                "!",
                FontId::proportional((9.0 * z).max(7.0)),
                Color32::BLACK,
            );
        }
        // Tunnlar utan motpart.
        let mut k = 0.0;
        for &(_, vni) in vx_rest.iter().filter(|(id, _)| *id == n.id) {
            let c = pos2(r.min.x - 2.0 * z, r.min.y + 6.0 * z + k * 16.0);
            let g = painter.layout_no_wrap(
                trf(format!("VNI {vni}")),
                FontId::proportional((9.5 * z).clamp(8.0, 13.0)),
                Color32::WHITE,
            );
            let br = Rect::from_min_size(
                pos2(c.x - g.size().x - 6.0, c.y - g.size().y / 2.0 - 1.0),
                g.size() + vec2(6.0, 2.0),
            );
            painter.rect_filled(br, CornerRadius::same(5), Color32::from_rgb(120, 60, 190));
            painter.galley(br.min + vec2(3.0, 1.0), g, Color32::WHITE);
            k += 1.0;
        }
    }
    for (pos, text) in cable_labels {
        pill(
            &painter,
            theme,
            pos,
            text,
            FontId::proportional((10.5 * z).clamp(9.0, 14.0)),
            ui.visuals().weak_text_color(),
        );
    }
    for (pos, text) in vx_labels {
        pill(
            &painter,
            theme,
            pos,
            text,
            FontId::proportional((10.5 * z).clamp(9.0, 14.0)),
            purple,
        );
    }

    // Paketet från Paketflöde: ovanpå kablar och enheter, under etiketterna.
    if let Some(cur) = live.flow {
        use crate::packetflow::Location;
        let at = match cur.at {
            Location::Node(id) => node_screen(topo, xfc, id),
            Location::Link { link, from_node, .. } => topo
                .links
                .iter()
                .position(|l| l.id == link)
                .and_then(|i| polys[i].as_ref())
                .zip(topo.link(link))
                .map(|(poly, l)| {
                    let d = poly.len() * cur.progress.clamp(0.0, 1.0);
                    let d = if l.a.node == from_node { d } else { poly.len() - d };
                    poly.at(d).0
                }),
        };
        if let Some(p) = at {
            crate::gui::packetflow_win::paint_packet(&painter, cur, p, p);
        }
    }

    // Statuspunkter och etiketter ovanpå ikonerna.
    let names_late = names;
    for (l, poly) in topo.links.iter().zip(&polys) {
        let Some(poly) = poly else { continue };
        let len = poly.len();
        let d = 30.0 * z + 4.0;
        if len < 2.0 * d + 10.0 {
            continue;
        }
        // Kablar bland flera parallella ligger med etiketterna på den yttre sidan.
        let off = cable_offset(topo, l);
        let outward = (off != 0.0)
            .then(|| {
                let (pa, pb) = (
                    node_screen(topo, xfc, l.a.node)?,
                    node_screen(topo, xfc, l.b.node)?,
                );
                let d = if l.a.node <= l.b.node { pb - pa } else { pa - pb };
                Some(vec2(-d.y, d.x).normalized() * off.signum())
            })
            .flatten();
        for (from_a, ep, peer) in [(true, &l.a, &l.b), (false, &l.b, &l.a)] {
            let o = end_oper(topo, live, ep, peer);
            let radius = (4.5 * z).max(3.0);
            let mut dot_distance = d;
            if let Some(caption) = captions.get(&ep.node) {
                // Pricken på en nedåtgående kabel kan annars hamna mitt i enhetens namn.
                let avoid = caption.expand(radius + 2.0);
                while dot_distance < len * 0.5 - radius * 2.0
                    && avoid.contains(poly.end_point(from_a, dot_distance).0)
                {
                    dot_distance += 2.0;
                }
            }
            let (c, _) = poly.end_point(from_a, dot_distance);
            let blocked = live.applied
                && crate::stp::port_state(topo, live.stp, l.id, ep.node)
                    .is_some_and(|p| crate::stp::is_blocked(&p.state));
            let color = if blocked { BLOCKED } else { oper_color(o) };
            painter.circle(c, radius, color, Stroke::new(1.0, Color32::from_gray(20)));
            if blocked {
                // Ett streck tvärs över kabeln och en förklaring.
                let (_, dir) = poly.end_point(from_a, dot_distance);
                let across = vec2(-dir.y, dir.x) * radius * 2.2;
                painter.line_segment([c - across, c + across], Stroke::new(2.0 * z, BLOCKED));
                if z >= 0.6 {
                    painter.text(
                        c + across * 1.6,
                        egui::Align2::CENTER_CENTER,
                        tr("spärrad"),
                        FontId::proportional((11.0 * z).clamp(9.0, 13.0)),
                        BLOCKED,
                    );
                }
            }
            if state.show_labels
                && z >= 0.6
                && len > 170.0 * z
                && let Some((main, vlan)) = end_label(topo, ep, peer)
            {
                let font = FontId::proportional((11.5 * z).clamp(10.0, 14.0));
                let col = Color32::from_gray(210);
                type Item = (String, Vec2, f32);
                let mut items: Vec<Item> = Vec::new();
                for (text, side) in [(Some(main), 1.0f32), (vlan, -1.0)] {
                    let Some(text) = text else { continue };
                    let g = painter.layout_no_wrap(text.clone(), font.clone(), col);
                    items.push((text, g.size() + vec2(8.0, 3.0), side));
                }
                // Etikettrutor för ett avstånd `dd` från enheten: huvudraden på ena sidan
                // (yttre sidan vid parallella kablar), VLAN på andra eller staplat utanför.
                let place = |dd: f32| -> Vec<Rect> {
                    let (p, dir) = poly.end_point(from_a, dd);
                    let mut normal = vec2(-dir.y, dir.x);
                    let flip = match outward {
                        Some(r) => normal.dot(r) < 0.0,
                        None => normal.y > 0.0,
                    };
                    if flip {
                        normal = -normal;
                    }
                    let mut stacked = 0.0;
                    items
                        .iter()
                        .map(|(_, size, side)| {
                            let half = normal.x.abs() * size.x / 2.0 + normal.y.abs() * size.y / 2.0;
                            let off = if outward.is_some() {
                                let o = stacked + half + 3.0;
                                stacked += 2.0 * half + 1.0;
                                o
                            } else {
                                side * (half + 3.0)
                            };
                            Rect::from_center_size(p + normal * off, *size)
                        })
                        .collect()
                };
                // Flytta utåt längs kabeln tills etiketterna inte täcker någon enhets namn.
                let mut dd = dot_distance + 10.0 * z + if outward.is_some() { 36.0 * z } else { 0.0 };
                while dd < len / 2.0 && place(dd).iter().any(|r| blocks.iter().any(|b| b.intersects(*r))) {
                    dd += 5.0 * z;
                }
                let rects = place(dd);
                for ((text, size, _), r) in items.iter().zip(rects) {
                    if let Some(c) = label_center(rect.shrink(5.0), r) {
                        // Vid kanten kan en etikett annars hamna rakt över kabeln.
                        let (anchor, _) = poly.end_point(from_a, dd);
                        let mirror = Rect::from_center_size(anchor + (anchor - r.center()), *size);
                        let c =
                            if outward.is_none() && c != r.center() && rect.shrink(5.0).contains_rect(mirror)
                            {
                                mirror.center()
                            } else {
                                c
                            };
                        let label = Rect::from_center_size(c, *size);
                        if blocks.iter().any(|b| b.intersects(label)) {
                            continue;
                        }
                        blocks.push(label);
                        pill(&painter, theme, c, text.clone(), font.clone(), col);
                    }
                }
            }
        }
    }

    // Enheternas namn överst, med bakgrund så att kablar inte täcker dem.
    for (r, g) in names_late {
        painter.rect_filled(r.expand2(vec2(3.0, 0.0)), CornerRadius::same(3), backdrop);
        painter.galley(r.min, g.clone(), name_col);
        painter.galley(r.min + vec2(0.6, 0.0), g, name_col);
    }

    if let Some(h) = response.hover_pos() {
        let r = Rect::from_center_size(h, Vec2::splat(ICON * z));
        match state.tool {
            Tool::Place(kind) => {
                paint_icon(&painter, r, kind, kind_color(kind, theme).gamma_multiply(0.5));
            }
            Tool::PlaceAppliance(a) => {
                let color = kind_color(a.node_kind(), theme).gamma_multiply(0.5);
                paint_appliance_icon(&painter, r, a, color);
            }
            _ => {}
        }
    }
    if let (Some(from), Some(h)) = (
        state.cable_from.and_then(|id| node_screen(topo, xfc, id)),
        response.hover_pos(),
    ) {
        painter.extend(Shape::dashed_line(&[from, h], Stroke::new(2.0, accent), 7.0, 5.0));
    }

    if topo.nodes.is_empty() && state.tool == Tool::Select && !state.hide_hints {
        let c = rect.center();
        if rect.width() >= 240.0 && rect.height() >= 185.0 {
            super::design::network(&painter, c - vec2(0., 35.), theme);
        }
        let title = c + vec2(0., if rect.height() >= 185.0 { 28.0 } else { -32.0 });
        painter.text(
            title,
            Align2::CENTER_CENTER,
            tr("Din första enhet"),
            FontId::proportional(20.0),
            name_col,
        );
        let color = ui.visuals().weak_text_color();
        let g = painter.layout(
            tr("Välj en enhet till vänster och klicka på ritytan för att placera den.").into(),
            FontId::proportional(14.0),
            color,
            (rect.width() - 30.0).clamp(100.0, 420.0),
        );
        painter.galley(title + vec2(-g.size().x / 2.0, 20.0), g, color);
    }

    super::machines_win::paint_legend(&painter, rect, topo, &state.unreachable);

    // Verktygstips om problem.
    if let Some(h) = hover
        && mode_idle(ui, drag_id)
    {
        let probs: Vec<&Problem> = match hit_test(topo, &xf, h) {
            Selection::Node(id) => node_problems(topo, live, id),
            Selection::Link(id) => link_problems(live, id),
            Selection::None => Vec::new(),
        };
        let vlans = match hit_test(topo, &xf, h) {
            Selection::Node(id) => topo.node(id).map(|n| &n.switch.vlan_names),
            _ => None,
        }
        .filter(|v| !v.is_empty());
        if !probs.is_empty() || vlans.is_some() {
            response.clone().on_hover_ui_at_pointer(|ui| {
                for (id, name) in vlans.into_iter().flatten() {
                    ui.label(format!("VLAN {id}: {name}"));
                }
                for p in probs {
                    ui.colored_label(sev_color(p.severity), trl(&p.message));
                }
            });
        }
    }

    if state.cable_from.is_some() || live.activity.values().any(|&a| a > 0.0) {
        ui.ctx().request_repaint();
    } else if live.applied && !vx_pairs.is_empty() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(40));
    }
    actions
}

fn mode_idle(ui: &egui::Ui, drag_id: egui::Id) -> bool {
    matches!(
        ui.data(|d| d.get_temp::<DragMode>(drag_id)),
        None | Some(DragMode::None)
    )
}

fn delete_selection(topo: &mut Topology, state: &mut CanvasState, actions: &mut Vec<CanvasAction>) {
    match state.selection {
        Selection::Node(id) => {
            topo.remove_node(id);
            if state.cable_from == Some(id) {
                state.cable_from = None;
            }
        }
        Selection::Link(id) => topo.remove_link(id),
        Selection::None => return,
    }
    state.selection = Selection::None;
    actions.push(CanvasAction::Changed);
}

fn paint_background(painter: &Painter, rect: Rect, xf: &Xf, theme: Theme) {
    painter.rect_filled(rect, 0, theme.canvas_bg());
    let mut step = 32.0 * xf.zoom;
    while step < 18.0 {
        step *= 2.0;
    }
    let sx = (xf.origin.x + xf.offset.x - rect.min.x).rem_euclid(step);
    let sy = (xf.origin.y + xf.offset.y - rect.min.y).rem_euclid(step);
    let dot = match theme {
        Theme::Mörkt => Color32::from_rgb(45, 59, 78),
        Theme::Ljust => Color32::from_rgb(208, 213, 222),
        Theme::HögKontrast => Color32::from_rgb(70, 70, 70),
    };
    let mut x = rect.min.x + sx;
    while x < rect.max.x {
        let mut y = rect.min.y + sy;
        while y < rect.max.y {
            painter.circle_filled(pos2(x, y), 1.2, dot);
            y += step;
        }
        x += step;
    }
}

/// Pil från `from` till `to` med spets.
fn arrow(painter: &Painter, from: Pos2, to: Pos2, stroke: Stroke, head: f32) {
    painter.line_segment([from, to], stroke);
    let d = (to - from).normalized();
    let n = vec2(-d.y, d.x);
    painter.line_segment([to, to - d * head + n * head * 0.6], stroke);
    painter.line_segment([to, to - d * head - n * head * 0.6], stroke);
}

/// En telefonlur, `s` ungefär enhetens storlek / 1,0.
fn handset(painter: &Painter, c: Pos2, s: f32, st: Stroke) {
    let w = s * 0.16;
    let points = vec![
        c + vec2(-w, s * 0.02),
        c + vec2(-w, -s * 0.03),
        c + vec2(-w * 0.5, -s * 0.06),
        c + vec2(w * 0.5, -s * 0.06),
        c + vec2(w, -s * 0.03),
        c + vec2(w, s * 0.02),
    ];
    painter.add(Shape::line(points, st));
}

/// Ritar en enhetsikon (används också i verktygspaletten). `rect` är ikonens yta.
pub fn paint_icon(painter: &Painter, rect: Rect, kind: NodeKind, color: Color32) {
    paint_icon_variant(painter, rect, kind, color, false);
}

/// Ritar ikonen för en förinställning. Webbservern är en dator med en jordglob
/// på skärmen, DNS-servern en dator med ett förstoringsglas och
/// lastbalanseraren en dator med en förgrening, så att de syns som egna enheter
/// i paletten.
pub fn paint_appliance_icon(painter: &Painter, rect: Rect, appliance: Appliance, color: Color32) {
    match appliance {
        Appliance::None => paint_icon(painter, rect, NodeKind::Pc, color),
        // VM-ikonen med systemets bokstav i hörnet.
        Appliance::Mikrotik | Appliance::Opnsense | Appliance::Vyos => {
            paint_icon(painter, rect, NodeKind::Vm, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.3, s * 0.28);
            let letter = match appliance {
                Appliance::Mikrotik => "M",
                Appliance::Opnsense => "O",
                _ => "V",
            };
            painter.circle_filled(c, s * 0.19, color);
            painter.text(
                c,
                Align2::CENTER_CENTER,
                letter,
                FontId::proportional(s * 0.28),
                Color32::BLACK,
            );
        }
        Appliance::Prometheus => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En kurva på skärmen.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let at = |x: f32, y: f32| c + vec2(x, y) * s;
            painter.add(Shape::line(
                vec![
                    at(-0.16, 0.06),
                    at(-0.08, -0.04),
                    at(0.0, 0.03),
                    at(0.08, -0.08),
                    at(0.16, -0.02),
                ],
                st,
            ));
        }
        Appliance::Grafana => {
            // En container med tre staplar.
            paint_icon(painter, rect, NodeKind::Container, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.18, s * 0.26);
            let st = Stroke::new((s * 0.05).max(1.0), color);
            for (i, h) in [0.10, 0.20, 0.15].into_iter().enumerate() {
                let x = (i as f32 - 1.0) * s * 0.08;
                painter.line_segment([c + vec2(x, 0.0), c + vec2(x, -h * s)], st);
            }
        }
        Appliance::Kubernetes => {
            // En container med ett sjukantigt hjul.
            paint_icon(painter, rect, NodeKind::Container, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.18, s * 0.18);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let at = |i: usize, r: f32| {
                let a = i as f32 / 7.0 * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
                c + vec2(a.cos(), a.sin()) * r
            };
            painter.add(Shape::closed_line((0..7).map(|i| at(i, s * 0.13)).collect(), st));
            for i in 0..7 {
                painter.line_segment([c, at(i, s * 0.09)], st);
            }
        }
        Appliance::Webbserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // Skärmens mitt i enhetsikonen (samma mått som `monitor`).
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let r = s * 0.12;
            let st = Stroke::new((s * 0.035).max(1.0), color);
            painter.circle_stroke(c, r, st);
            painter.line_segment([c - vec2(r, 0.0), c + vec2(r, 0.0)], st);
            let mut pts = Vec::with_capacity(25);
            for k in 0..=24 {
                let a = k as f32 / 24.0 * std::f32::consts::TAU;
                pts.push(c + vec2(0.42 * r * a.cos(), r * a.sin()));
            }
            painter.add(Shape::closed_line(pts, st));
        }
        Appliance::Dns => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // Ett förstoringsglas på skärmen: en uppslagning i namnservern.
            let c = rect.center() + vec2(0.0, -s * 0.12) - vec2(s * 0.02, 0.0);
            let r = s * 0.11;
            let st = Stroke::new((s * 0.035).max(1.0), color);
            painter.circle_stroke(c, r, st);
            let grip = vec2(r * 0.72, r * 0.72);
            painter.line_segment([c + grip, c + grip * 1.9], st);
        }
        Appliance::Webbrandvagg => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En sköld på skärmen.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let (w, h) = (s * 0.11, s * 0.13);
            let points = [
                c + vec2(-w, -h * 0.8),
                c + vec2(0.0, -h),
                c + vec2(w, -h * 0.8),
                c + vec2(w * 0.8, h * 0.4),
                c + vec2(0.0, h),
                c + vec2(-w * 0.8, h * 0.4),
                c + vec2(-w, -h * 0.8),
            ];
            for p in points.windows(2) {
                painter.line_segment([p[0], p[1]], st);
            }
        }
        Appliance::Lastbalanserare => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En förgrening på skärmen: trafiken delas mellan två servrar.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let head = s * 0.05;
            let start = c - vec2(s * 0.13, 0.0);
            painter.line_segment([start, c], st);
            arrow(painter, c, c + vec2(s * 0.14, -s * 0.08), st, head);
            arrow(painter, c, c + vec2(s * 0.14, s * 0.08), st, head);
        }
        Appliance::Databasserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En databassymbol på skärmen: en cylinder med två skivor.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let rx = s * 0.11;
            let ry = s * 0.04;
            let top = c.y - s * 0.09;
            let bottom = c.y + s * 0.09;
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let ring = |y: f32| {
                (0..=24)
                    .map(|k| {
                        let a = k as f32 / 24.0 * std::f32::consts::TAU;
                        pos2(c.x + rx * a.cos(), y + ry * a.sin())
                    })
                    .collect::<Vec<_>>()
            };
            painter.line_segment([pos2(c.x - rx, top), pos2(c.x - rx, bottom)], st);
            painter.line_segment([pos2(c.x + rx, top), pos2(c.x + rx, bottom)], st);
            painter.add(Shape::closed_line(ring(top), st));
            painter.add(Shape::closed_line(ring(bottom), st));
        }
        Appliance::Proxyserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En sköld på skärmen: proxyn vaktar trafiken åt de andra.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let half = s * 0.1;
            let top = c.y - s * 0.11;
            let mid = c.y + s * 0.02;
            let bottom = c.y + s * 0.11;
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let pts = vec![
                pos2(c.x - half, top),
                pos2(c.x + half, top),
                pos2(c.x + half, mid),
                pos2(c.x, bottom),
                pos2(c.x - half, mid),
            ];
            painter.add(Shape::closed_line(pts, st));
        }
        Appliance::Epostserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // Ett kuvert på skärmen.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let env = Rect::from_center_size(c, vec2(s * 0.3, s * 0.2));
            painter.rect_stroke(env, CornerRadius::same(1), st, StrokeKind::Middle);
            painter.line_segment([env.left_top(), c + vec2(0.0, s * 0.02)], st);
            painter.line_segment([env.right_top(), c + vec2(0.0, s * 0.02)], st);
        }
        Appliance::Katalogserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // Ett träd på skärmen: en rot med två poster under.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let top = c - vec2(0.0, s * 0.08);
            for dx in [-s * 0.11, s * 0.11] {
                let leaf = c + vec2(dx, s * 0.07);
                painter.line_segment([top, leaf], st);
                painter.circle_stroke(leaf, s * 0.035, st);
            }
            painter.circle_stroke(top, s * 0.035, st);
        }
        Appliance::Domankontrollant => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En trekant på skärmen: domänens träd.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let top = c - vec2(0.0, s * 0.11);
            let left = c + vec2(-s * 0.12, s * 0.08);
            let right = c + vec2(s * 0.12, s * 0.08);
            painter.add(Shape::closed_line(vec![top, right, left], st));
            painter.circle_filled(top, s * 0.03, color);
        }
        Appliance::Filserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En mapp på skärmen.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let body = Rect::from_center_size(c + vec2(0.0, s * 0.015), vec2(s * 0.26, s * 0.15));
            painter.rect_stroke(body, 1.0, st, egui::StrokeKind::Middle);
            let tab = body.left_top();
            painter.line_segment([tab, tab + vec2(s * 0.03, -s * 0.04)], st);
            painter.line_segment(
                [tab + vec2(s * 0.03, -s * 0.04), tab + vec2(s * 0.11, -s * 0.04)],
                st,
            );
            painter.line_segment([tab + vec2(s * 0.11, -s * 0.04), tab + vec2(s * 0.14, 0.0)], st);
        }
        Appliance::Telefonvaxel => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En telefonlur över tre linjer: en växel.
            let c = rect.center() + vec2(0.0, -s * 0.14);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            handset(painter, c, s * 0.8, st);
            for i in [-1.0, 0.0, 1.0] {
                let x = c.x + i * s * 0.09;
                painter.line_segment([pos2(x, c.y + s * 0.03), pos2(x, c.y + s * 0.09)], st);
            }
        }
        Appliance::Mqttmaklare => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En punkt med tre ringar: den som tar emot och skickar vidare.
            let c = rect.center() + vec2(0.0, -s * 0.07);
            let st = Stroke::new((s * 0.03).max(1.0), color);
            painter.circle_filled(c, s * 0.03, color);
            painter.circle_stroke(c, s * 0.07, st);
            painter.circle_stroke(c, s * 0.12, st);
        }
        Appliance::Sensor => {
            let s = rect.width().min(rect.height());
            let c = rect.center();
            let st = Stroke::new((s * 0.04).max(1.0), color);
            // En mätare: punkten och vågorna runt den.
            painter.circle_filled(c, s * 0.07, color);
            painter.circle_stroke(c, s * 0.2, st);
            painter.circle_stroke(c, s * 0.32, st);
        }
        Appliance::Styrdon => {
            let s = rect.width().min(rect.height());
            let c = rect.center();
            let st = Stroke::new((s * 0.04).max(1.0), color);
            // En lampa: kula, sockel och strålar.
            let top = c + vec2(0.0, -s * 0.08);
            painter.circle_stroke(top, s * 0.18, st);
            let base = Rect::from_center_size(c + vec2(0.0, s * 0.18), vec2(s * 0.16, s * 0.12));
            painter.rect_stroke(base, 1.0, st, egui::StrokeKind::Middle);
            for dx in [-1.0, 0.0, 1.0] {
                let a = top + vec2(dx * s * 0.2, -s * if dx == 0.0 { 0.22 } else { 0.14 });
                painter.line_segment([a, a + vec2(dx * s * 0.08, -s * 0.07)], st);
            }
        }
        Appliance::Iptelefon => {
            let s = rect.width().min(rect.height());
            let c = rect.center();
            let st = Stroke::new((s * 0.04).max(1.0), color);
            // Apparaten med display, knappar och luren ovanpå.
            let body = Rect::from_center_size(c + vec2(0.0, s * 0.08), vec2(s * 0.56, s * 0.34));
            painter.rect_stroke(body, s * 0.05, st, egui::StrokeKind::Middle);
            let screen =
                Rect::from_min_size(body.left_top() + vec2(s * 0.06, s * 0.05), vec2(s * 0.2, s * 0.1));
            painter.rect_stroke(screen, 1.0, st, egui::StrokeKind::Middle);
            for x in 0..3 {
                for y in 0..3 {
                    let p =
                        body.left_top() + vec2(s * (0.34 + 0.07 * x as f32), s * (0.08 + 0.08 * y as f32));
                    painter.circle_filled(p, s * 0.018, color);
                }
            }
            handset(
                painter,
                c - vec2(0.0, s * 0.2),
                s * 1.8,
                Stroke::new((s * 0.07).max(1.5), color),
            );
        }
        Appliance::Radiusserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En nyckel på skärmen.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let bow = c - vec2(s * 0.08, 0.0);
            painter.circle_stroke(bow, s * 0.055, st);
            let tip = c + vec2(s * 0.14, 0.0);
            painter.line_segment([bow + vec2(s * 0.055, 0.0), tip], st);
            painter.line_segment([tip, tip + vec2(0.0, s * 0.06)], st);
            painter.line_segment([tip - vec2(s * 0.05, 0.0), tip + vec2(-s * 0.05, s * 0.045)], st);
        }
        Appliance::Tacacsserver => {
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            // En sköld på skärmen.
            let c = rect.center() + vec2(0.0, -s * 0.12);
            let half = s * 0.09;
            let pts = vec![
                pos2(c.x - half, c.y - s * 0.09),
                pos2(c.x + half, c.y - s * 0.09),
                pos2(c.x + half, c.y + s * 0.01),
                pos2(c.x, c.y + s * 0.1),
                pos2(c.x - half, c.y + s * 0.01),
            ];
            painter.add(Shape::closed_line(pts, Stroke::new((s * 0.035).max(1.0), color)));
        }
        Appliance::Linuxrouter => {
            // En router med en sköld: routing, NAT och brandvägg i en enhet.
            paint_icon(painter, rect, NodeKind::Router, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.18, s * 0.18);
            let half = s * 0.11;
            let top = c.y - s * 0.12;
            let mid = c.y + s * 0.02;
            let bottom = c.y + s * 0.12;
            let st = Stroke::new((s * 0.04).max(1.0), color);
            let pts = vec![
                pos2(c.x - half, top),
                pos2(c.x + half, top),
                pos2(c.x + half, mid),
                pos2(c.x, bottom),
                pos2(c.x - half, mid),
            ];
            painter.add(Shape::closed_line(pts, st));
        }
        Appliance::Brandvagg => {
            // En router med en tegelmur: brandväggen stoppar trafiken mellan zonerna.
            paint_icon(painter, rect, NodeKind::Router, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.18, s * 0.18);
            let half = s * 0.12;
            let top = c.y - s * 0.1;
            let mid = c.y;
            let bottom = c.y + s * 0.1;
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let wall = Rect::from_min_max(pos2(c.x - half, top), pos2(c.x + half, bottom));
            painter.rect_stroke(wall, CornerRadius::same(1), st, StrokeKind::Middle);
            painter.line_segment([pos2(c.x - half, mid), pos2(c.x + half, mid)], st);
            // Förskjutna fogar: en i mitten övre varvet, två i undre.
            painter.line_segment([pos2(c.x, top), pos2(c.x, mid)], st);
            painter.line_segment([pos2(c.x - half * 0.5, mid), pos2(c.x - half * 0.5, bottom)], st);
            painter.line_segment([pos2(c.x + half * 0.5, mid), pos2(c.x + half * 0.5, bottom)], st);
        }
        Appliance::Vpn => {
            // En router med ett hänglås: den krypterade tunneln.
            paint_icon(painter, rect, NodeKind::Router, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.18, s * 0.18);
            let w = s * 0.2;
            let h = s * 0.16;
            let st = Stroke::new((s * 0.035).max(1.0), color);
            let body = Rect::from_center_size(c + vec2(0.0, h * 0.2), vec2(w, h));
            painter.rect_stroke(body, CornerRadius::same(1), st, StrokeKind::Middle);
            let r = w * 0.3;
            let mut pts = Vec::with_capacity(13);
            for k in 0..=12 {
                let a = std::f32::consts::PI + k as f32 / 12.0 * std::f32::consts::PI;
                pts.push(c + vec2(r * a.cos(), h * 0.2 + r * a.sin()));
            }
            painter.add(Shape::line(pts, st));
        }
        Appliance::Accesspunkt => {
            // En dosa med antenn och radiovågor.
            let s = rect.width().min(rect.height());
            let c = rect.center();
            let st = Stroke::new((s * 0.055).max(1.2), color);
            let body = Rect::from_center_size(c + vec2(0.0, s * 0.2), vec2(s * 0.66, s * 0.22));
            painter.rect_stroke(body, CornerRadius::same(3), st, StrokeKind::Middle);
            painter.circle_filled(c + vec2(-s * 0.2, s * 0.2), s * 0.035, color);
            let top = c - vec2(0.0, s * 0.08);
            painter.line_segment([c + vec2(0.0, s * 0.09), top], st);
            for r in [0.13_f32, 0.24] {
                let pts = (0..=10)
                    .map(|k| {
                        let a = std::f32::consts::PI * (1.22 + 0.056 * k as f32);
                        top + vec2(r * s * a.cos(), r * s * a.sin())
                    })
                    .collect();
                painter.add(Shape::line(pts, st));
            }
        }
        Appliance::Overvakning => {
            // En dator med en pulskurva: övervakningen.
            paint_icon(painter, rect, NodeKind::Pc, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.18, s * 0.16);
            let st = Stroke::new((s * 0.04).max(1.0), color);
            let p = [
                (-0.18, 0.0),
                (-0.08, 0.0),
                (-0.03, -0.12),
                (0.04, 0.1),
                (0.09, 0.0),
                (0.18, 0.0),
            ];
            painter.add(Shape::line(
                p.iter().map(|(x, y)| c + vec2(x * s, y * s)).collect(),
                st,
            ));
        }
        Appliance::Ids => {
            // En router med ett öga: IDS/IPS:en bevakar trafiken.
            paint_icon(painter, rect, NodeKind::Router, color);
            let s = rect.width().min(rect.height());
            let c = rect.center() + vec2(s * 0.18, s * 0.18);
            let w = s * 0.13;
            let h = s * 0.08;
            let st = Stroke::new((s * 0.035).max(1.0), color);
            // Ögats kontur: två bågar som möts i hörnen.
            let mut pts = Vec::with_capacity(25);
            for k in 0..=12 {
                let x = -w + 2.0 * w * k as f32 / 12.0;
                let y = -h * (1.0 - (x / w).powi(2));
                pts.push(c + vec2(x, y));
            }
            for k in (0..=12).rev() {
                let x = -w + 2.0 * w * k as f32 / 12.0;
                let y = h * (1.0 - (x / w).powi(2));
                pts.push(c + vec2(x, y));
            }
            painter.add(Shape::closed_line(pts, st));
            painter.circle_filled(c, h * 0.55, color);
        }
    }
}

/// Som `paint_icon`; `in_root` ritar en värd som är datorn själv som en bärbar dator.
fn paint_icon_variant(painter: &Painter, rect: Rect, kind: NodeKind, color: Color32, in_root: bool) {
    let s = rect.width().min(rect.height());
    let sq = Rect::from_center_size(rect.center(), Vec2::splat(s));
    let p = |x: f32, y: f32| sq.min + vec2(x, y) * s;
    let rr = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(p(x0, y0), p(x1, y1));
    let w = (s * 0.045).max(1.0);
    let st = Stroke::new(w, color);
    let fill = color.gamma_multiply(0.22);
    let round = CornerRadius::same((s * 0.1).clamp(1.0, 12.0) as u8);
    let font = |f: f32| FontId::proportional((s * f).max(6.0));

    let monitor = |screen: Rect, stand: bool| {
        painter.rect(screen, round, fill, st, StrokeKind::Middle);
        painter.rect_filled(screen.shrink(s * 0.06), 2, color.gamma_multiply(0.35));
        if stand {
            let cx = screen.center().x;
            painter.line_segment([pos2(cx, screen.max.y), pos2(cx, screen.max.y + s * 0.12)], st);
            painter.line_segment(
                [
                    pos2(cx - s * 0.2, screen.max.y + s * 0.14),
                    pos2(cx + s * 0.2, screen.max.y + s * 0.14),
                ],
                Stroke::new(w * 1.6, color),
            );
        }
    };
    let switch_arrows = |y1: f32, y2: f32, x0: f32, x1: f32| {
        arrow(painter, p(x0, y1), p(x1, y1), st, s * 0.1);
        arrow(painter, p(x1, y2), p(x0, y2), st, s * 0.1);
    };

    match kind {
        NodeKind::Pc => monitor(rr(0.12, 0.12, 0.88, 0.64), true),
        NodeKind::Router => {
            let c = sq.center();
            let r = s * 0.42;
            painter.circle(c, r, fill, st);
            let k = r * 0.68;
            arrow(painter, c - vec2(k, 0.0), c + vec2(k, 0.0), st, s * 0.1);
            arrow(painter, c + vec2(k, 0.0), c - vec2(k, 0.0), st, s * 0.1);
            arrow(painter, c - vec2(0.0, k), c + vec2(0.0, k), st, s * 0.1);
            arrow(painter, c + vec2(0.0, k), c - vec2(0.0, k), st, s * 0.1);
        }
        NodeKind::Switch => {
            painter.rect(rr(0.06, 0.26, 0.94, 0.74), round, fill, st, StrokeKind::Middle);
            switch_arrows(0.42, 0.58, 0.2, 0.8);
        }
        NodeKind::OvsSwitch => {
            painter.rect(rr(0.06, 0.2, 0.94, 0.8), round, fill, st, StrokeKind::Middle);
            switch_arrows(0.34, 0.5, 0.2, 0.8);
            painter.text(p(0.5, 0.67), Align2::CENTER_CENTER, tr("OVS"), font(0.17), color);
        }
        NodeKind::Host if in_root => {
            monitor(rr(0.18, 0.14, 0.82, 0.62), false);
            painter.add(Shape::convex_polygon(
                vec![p(0.1, 0.8), p(0.9, 0.8), p(0.82, 0.68), p(0.18, 0.68)],
                fill,
                st,
            ));
            painter.line_segment([p(0.4, 0.74), p(0.6, 0.74)], st);
        }
        NodeKind::Host => {
            painter.rect(rr(0.14, 0.08, 0.86, 0.92), round, fill, st, StrokeKind::Middle);
            painter.line_segment([p(0.14, 0.38), p(0.86, 0.38)], st);
            painter.circle_filled(p(0.27, 0.23), s * 0.035, color);
            painter.line_segment([p(0.4, 0.23), p(0.76, 0.23)], st);
            switch_arrows(0.52, 0.72, 0.3, 0.7);
        }
        NodeKind::Vm => {
            let frame = rr(0.04, 0.06, 0.96, 0.94);
            let pts = [
                frame.left_top(),
                frame.right_top(),
                frame.right_bottom(),
                frame.left_bottom(),
                frame.left_top(),
            ];
            painter.extend(Shape::dashed_line(
                &pts,
                Stroke::new(w, color.gamma_multiply(0.8)),
                s * 0.09,
                s * 0.06,
            ));
            monitor(rr(0.18, 0.17, 0.82, 0.58), true);
            painter.text(p(0.5, 0.375), Align2::CENTER_CENTER, tr("VM"), font(0.2), color);
        }
        NodeKind::Container => {
            // En låda av travade lådor: tre rader med små hål.
            for (i, y) in [0.2, 0.42, 0.64].into_iter().enumerate() {
                painter.rect(rr(0.1, y, 0.9, y + 0.2), round, fill, st, StrokeKind::Middle);
                let x = 0.2 + 0.1 * (i % 2) as f32;
                painter.line_segment([p(x, y + 0.1), p(x + 0.22, y + 0.1)], st);
                painter.circle_filled(p(0.8, y + 0.1), s * 0.03, color);
            }
        }
        NodeKind::External => {
            painter.rect(rr(0.12, 0.28, 0.92, 0.7), round, fill, st, StrokeKind::Middle);
            painter.rect_filled(rr(0.06, 0.18, 0.14, 0.82), 1, color);
            painter.rect_stroke(rr(0.4, 0.38, 0.7, 0.58), 2, st, StrokeKind::Middle);
            for i in 0..6 {
                let x = 0.3 + i as f32 * 0.1;
                painter.rect_filled(rr(x, 0.7, x + 0.06, 0.84), 0, color);
            }
        }
        NodeKind::Azure | NodeKind::Aws => {
            // Ett moln som en enda form: konturen är unionen av tre cirklar och
            // en rundad botten. Formen är stjärnformad kring `c`, så den fylls
            // med en triangelsolfjäder och ritas runt med en enda linje.
            let bubbles = [(0.31, 0.56, 0.16), (0.53, 0.43, 0.22), (0.73, 0.57, 0.14)];
            let (bx0, by0, bx1, by1) = (0.15, 0.55, 0.87, 0.75);
            let c = p(0.52, 0.6);
            let inside = |q: Pos2, skip: usize| {
                bubbles
                    .iter()
                    .enumerate()
                    .any(|(i, &(x, y, r))| i != skip && q.distance(p(x, y)) < s * r - 0.5)
                    || (q.x > p(bx0, 0.0).x + 0.5
                        && q.x < p(bx1, 0.0).x - 0.5
                        && q.y > p(0.0, by0).y + 0.5
                        && q.y < p(0.0, by1).y - 0.5)
            };
            let mut pts: Vec<Pos2> = Vec::new();
            for (i, &(x, y, r)) in bubbles.iter().enumerate() {
                for k in 0..48 {
                    let a = k as f32 / 48.0 * std::f32::consts::TAU;
                    let q = p(x, y) + vec2(a.cos(), a.sin()) * s * r;
                    if !inside(q, i) && q.y <= p(0.0, by1).y {
                        pts.push(q);
                    }
                }
            }
            for k in 0..=24 {
                let t = k as f32 / 24.0;
                for q in [
                    p(bx0 + (bx1 - bx0) * t, by1),
                    p(bx0, by0 + (by1 - by0) * t),
                    p(bx1, by0 + (by1 - by0) * t),
                ] {
                    if !inside(q, usize::MAX) {
                        pts.push(q);
                    }
                }
            }
            pts.sort_by(|a, b| {
                let fa = (a.y - c.y).atan2(a.x - c.x);
                let fb = (b.y - c.y).atan2(b.x - c.x);
                fa.total_cmp(&fb)
            });
            let mut mesh = egui::Mesh::default();
            mesh.colored_vertex(c, fill);
            for q in &pts {
                mesh.colored_vertex(*q, fill);
            }
            let n = pts.len() as u32;
            for i in 0..n {
                mesh.add_triangle(0, 1 + i, 1 + (i + 1) % n);
            }
            painter.add(mesh);
            painter.add(egui::Shape::closed_line(pts, st));
            let (text, size) = if kind == NodeKind::Aws {
                ("AWS", 0.17)
            } else {
                (tr("AZ"), 0.2)
            };
            painter.text(p(0.52, 0.63), Align2::CENTER_CENTER, text, font(size), color);
        }
    }
}

/// Behåll "Visa allt" när ritytan ändrar storlek. Vid manuell zoom eller
/// panorering behåller vi i stället samma mittpunkt och skala.
pub fn resize(state: &mut CanvasState, topo: &Topology, old: Rect, new: Rect) {
    let mut fitted = CanvasState::default();
    zoom_to_fit(&mut fitted, topo, old);
    if fitted.zoom == state.zoom && fitted.offset == state.offset {
        zoom_to_fit(state, topo, new);
    } else {
        state.offset += (new.size() - old.size()) * 0.5;
    }
}

/// Zoomar och panorerar så att alla enheter syns i `view` (ritytans yta på skärmen).
pub fn zoom_to_fit(state: &mut CanvasState, topo: &Topology, view: Rect) {
    if topo.nodes.is_empty() {
        state.zoom = 1.0;
        state.offset = view.size() / 2.0;
        return;
    }
    let mut min = pos2(f32::MAX, f32::MAX);
    let mut max = pos2(f32::MIN, f32::MIN);
    for n in &topo.nodes {
        min = min.min(pos2(n.pos[0], n.pos[1]));
        max = max.max(pos2(n.pos[0], n.pos[1]));
    }
    let size = max - min;
    let avail = (view.size() - (view.size() * 0.32).min(Vec2::splat(184.0))).max(Vec2::splat(1.0));
    let zx = if size.x > 0.0 { avail.x / size.x } else { f32::MAX };
    let zy = if size.y > 0.0 { avail.y / size.y } else { f32::MAX };
    state.zoom = zx.min(zy).clamp(ZOOM_MIN, 1.5);
    let c = min + size / 2.0;
    state.offset = view.size() / 2.0 - c.to_vec2() * state.zoom;
}

/// Kort text för problemtypen på den nod där vägen tar slut.
fn problem_label(p: Option<crate::pathtrace::Problem>) -> &'static str {
    use crate::pathtrace::Problem::*;
    match p {
        Some(NoAddress) => tr("ingen adress"),
        Some(MissingRoute) => tr("ingen rutt"),
        Some(WrongGateway) => tr("fel gateway"),
        Some(IfaceDown) => tr("gränssnitt nere"),
        Some(WrongMask) => tr("fel nätmask"),
        Some(VlanMismatch) => tr("VLAN stämmer inte"),
        Some(ForwardingOff) => tr("vidarebefordrar inte"),
        Some(Firewall) => tr("brandvägg"),
        Some(NotForwarded) => tr("ingen port vidarebefordrad"),
        Some(NoPath) => tr("ingen väg"),
        Some(NoReturnRoute) => tr("ingen returväg"),
        Some(VpnDown) => tr("tunneln är inte uppe"),
        Some(VpnKey) => tr("nycklarna matchar inte"),
        _ => tr("stannar här"),
    }
}

/// Genomskinliga hullar runt nät (heldragna) och, om `vlans`, VLAN (streckade) med en liten
/// etikett längst upp till vänster inne i hullet. Ett hull som spänner över mer än två rader och
/// skulle täcka orelaterade enheter hoppas över.
fn paint_groups(
    painter: &Painter,
    topo: &Topology,
    xf: Xf,
    groups: &[Group],
    view: Rect,
    vlans: bool,
    theme: Theme,
) {
    let z = xf.zoom;
    for g in groups {
        let vlan = g.kind == GroupKind::Vlan;
        if vlan && !vlans {
            continue;
        }
        let pts: Vec<[f32; 2]> = g
            .nodes
            .iter()
            .filter_map(|id| node_screen(topo, xf, *id))
            .map(|p| [p.x, p.y])
            .collect();
        if pts.len() < 2 {
            continue;
        }
        let hull = crate::layout::hull(&pts, (if vlan { 46.0 } else { 50.0 }) * z);
        let hull_pts: Vec<Pos2> = hull.iter().map(|q| pos2(q[0], q[1])).collect();
        if hull_pts.len() < 3 {
            continue;
        }
        let bounds = Rect::from_points(&hull_pts);
        if !bounds.intersects(view) {
            continue;
        }
        // Täcker hullet orelaterade enheter och är högt? Hoppa över: det blir bara oreda.
        let tall = bounds.height() > 1.5 * ROW_SPACING * z;
        if tall || g.nodes.len() > 3 {
            let covers_other = topo.nodes.iter().any(|n| {
                !g.nodes.contains(&n.id)
                    && node_screen(topo, xf, n.id).is_some_and(|p| point_in_convex(&hull_pts, p))
            });
            if covers_other {
                continue;
            }
        }
        let [r, gr, b] = crate::export::GROUP_COLORS[g.color_idx % crate::export::GROUP_COLORS.len()];
        let c = Color32::from_rgb(r, gr, b);
        painter.add(Shape::convex_polygon(
            hull_pts.clone(),
            c.gamma_multiply(if vlan { 0.07 } else { 0.12 }),
            if vlan {
                Stroke::NONE
            } else {
                Stroke::new(1.5, c.gamma_multiply(0.8))
            },
        ));
        if vlan {
            let mut closed = hull_pts.clone();
            closed.push(hull_pts[0]);
            painter.extend(Shape::dashed_line(
                &closed,
                Stroke::new(2.0, c.gamma_multiply(0.85)),
                10.0 * z.max(0.6),
                6.0 * z.max(0.6),
            ));
        }
        if z >= 0.35 {
            let font = FontId::proportional((12.0 * z).clamp(10.0, 15.0));
            // Längst upp till vänster inne i hullet: följ vänsterkanten en bit ner.
            let y = bounds.min.y + 6.0;
            let x = left_edge_at(&hull_pts, y + 8.0).unwrap_or(bounds.min.x) + 8.0;
            let (bg, fg) = pill_colors(theme, c);
            let gal = painter.layout_no_wrap(trl(&g.label).into_owned(), font, fg);
            let rect = Rect::from_min_size(pos2(x, y), gal.size() + vec2(8.0, 3.0));
            painter.rect_filled(rect, CornerRadius::same(4), bg);
            painter.galley(rect.min + vec2(4.0, 1.5), gal, fg);
        }
    }
}

/// Ungefärligt radavstånd i världskoordinater som auto-placeringen ger.
const ROW_SPACING: f32 = 130.0;

/// Ligger `p` inuti den konvexa polygonen (valfri lindning)?
fn point_in_convex(poly: &[Pos2], p: Pos2) -> bool {
    let (mut pos, mut neg) = (false, false);
    for i in 0..poly.len() {
        let (a, b) = (poly[i], poly[(i + 1) % poly.len()]);
        let cr = (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x);
        pos |= cr > 0.0;
        neg |= cr < 0.0;
    }
    !(pos && neg)
}

/// Polygonens vänstraste x på höjden `y`.
fn left_edge_at(poly: &[Pos2], y: f32) -> Option<f32> {
    let mut best: Option<f32> = None;
    for i in 0..poly.len() {
        let (a, b) = (poly[i], poly[(i + 1) % poly.len()]);
        if (a.y - y) * (b.y - y) <= 0.0 && (a.y - b.y).abs() > 1e-4 {
            let x = a.x + (b.x - a.x) * (y - a.y) / (b.y - a.y);
            best = Some(best.map_or(x, |v: f32| v.min(x)));
        }
    }
    best
}

/// Flyttar vyn så att enheten ligger synligt i `view` (om den inte redan gör det).
pub fn scroll_to_node(state: &mut CanvasState, topo: &Topology, id: NodeId, view: Rect) {
    let Some(n) = topo.node(id) else { return };
    let w = pos2(n.pos[0], n.pos[1]);
    let on_screen = w.to_vec2() * state.zoom + state.offset;
    let inner = Rect::from_min_size(pos2(0.0, 0.0), view.size()).shrink(60.0);
    if !inner.contains(on_screen.to_pos2()) {
        state.offset = view.size() / 2.0 - w.to_vec2() * state.zoom;
    }
}

/// En ram runt varje Kubernetes-kluster med antalet poddar på noderna, och när
/// en nod är markerad de VXLAN-tunnlar som bär poddnätet mellan dem.
fn k8s_overlay(painter: &Painter, topo: &Topology, state: &CanvasState, xf: &Xf, col: Color32) {
    let z = state.zoom;
    let font = FontId::proportional((12.0 * z).clamp(9.0, 16.0));
    for name in crate::k8s::cluster_names(topo) {
        let nodes: Vec<&Node> = crate::k8s::members(topo, &name).collect();
        let Some(frame) = nodes
            .iter()
            .map(|n| {
                let r = xf.node_rect(n.pos);
                Rect::from_min_max(r.min - vec2(16.0, 24.0) * z, r.max + vec2(16.0, 46.0) * z)
            })
            .reduce(|a, b| a.union(b))
        else {
            continue;
        };
        painter.rect_filled(frame, CornerRadius::same(10), col.gamma_multiply(0.06));
        painter.rect_stroke(
            frame,
            CornerRadius::same(10),
            Stroke::new(1.5, col.gamma_multiply(0.6)),
            StrokeKind::Middle,
        );
        painter.text(
            frame.min + vec2(8.0, 4.0),
            egui::Align2::LEFT_TOP,
            format!("Kubernetes: {name}"),
            font.clone(),
            col,
        );
        for n in &nodes {
            if let Some(pods) = state.k8s_pods.get(&n.id) {
                let r = xf.node_rect(n.pos);
                painter.text(
                    pos2(r.center().x, r.max.y + 30.0 * z),
                    egui::Align2::CENTER_CENTER,
                    crate::i18n::trf(format!("{pods} poddar")),
                    font.clone(),
                    col,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_distance() {
        let (a, b) = (pos2(0.0, 0.0), pos2(10.0, 0.0));
        assert!((dist_to_segment(pos2(5.0, 3.0), a, b) - 3.0).abs() < 1e-5);
        assert!((dist_to_segment(pos2(-3.0, 4.0), a, b) - 5.0).abs() < 1e-5);
        assert!((dist_to_segment(pos2(1.0, 1.0), a, a) - 2f32.sqrt()).abs() < 1e-5);
    }

    #[test]
    fn transform_roundtrip() {
        let xf = Xf {
            origin: pos2(100.0, 50.0),
            offset: vec2(20.0, -10.0),
            zoom: 2.0,
        };
        assert_eq!(xf.to_screen(pos2(5.0, 5.0)), pos2(130.0, 50.0));
        let w = pos2(-12.0, 33.0);
        assert!((xf.to_world(xf.to_screen(w)) - w).length() < 1e-4);
    }

    #[test]
    fn fit_centres_nodes() {
        let mut t = Topology::default();
        t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.add_node(NodeKind::Pc, [200.0, 100.0]);
        let mut st = CanvasState::default();
        let view = Rect::from_min_size(pos2(300.0, 40.0), vec2(1000.0, 600.0));
        zoom_to_fit(&mut st, &t, view);
        let mid = st.offset + vec2(100.0, 50.0) * st.zoom;
        assert!((mid - view.size() / 2.0).length() < 1e-3);
        assert!(st.zoom <= 1.5 && st.zoom >= 0.3);
    }

    #[test]
    fn zoom_preserves_anchor_at_both_limits() {
        let view = Rect::from_min_size(pos2(222.0, 84.0), vec2(700.0, 400.0));
        let at = view.center() + vec2(25.0, 80.0);
        let mut state = CanvasState::default();
        let world = Xf::new(view, &state).to_world(at);
        for (factor, expected) in [(10.0, ZOOM_MAX), (0.01, ZOOM_MIN)] {
            zoom_at(&mut state, view, at, factor);
            assert_eq!(state.zoom, expected);
            assert!(Xf::new(view, &state).to_screen(world).distance(at) < 0.001);
        }
    }

    #[test]
    fn resizing_respects_fit_and_manual_pan() {
        let mut t = Topology::default();
        t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.add_node(NodeKind::Pc, [400.0, 200.0]);
        let large = Rect::from_min_size(pos2(222.0, 84.0), vec2(860.0, 600.0));
        let small = Rect::from_min_size(pos2(222.0, 117.0), vec2(300.0, 280.0));
        let mut state = CanvasState::default();
        zoom_to_fit(&mut state, &t, large);
        resize(&mut state, &t, large, small);
        let xf = Xf::new(small, &state);
        assert!(t.nodes.iter().all(|n| small.contains_rect(xf.node_rect(n.pos))));

        state.offset += vec2(20.0, 15.0);
        let zoom = state.zoom;
        let center = Xf::new(small, &state).to_world(small.center());
        resize(&mut state, &t, small, large);
        assert_eq!(state.zoom, zoom);
        assert!(Xf::new(large, &state).to_world(large.center()).distance(center) < 0.001);
    }

    #[test]
    fn oversized_and_offscreen_labels() {
        let view = Rect::from_min_size(pos2(100.0, 80.0), vec2(80.0, 30.0));
        let huge = Rect::from_center_size(view.min, vec2(400.0, 60.0));
        assert_eq!(label_center(view, huge), Some(view.center()));
        let outside = Rect::from_min_size(pos2(5.0, 40.0), vec2(40.0, 20.0));
        assert_eq!(label_center(view, outside), None);
        let at_edge = Rect::from_center_size(view.max, vec2(20.0, 10.0));
        assert_eq!(label_center(view, at_edge), Some(view.max - vec2(10.0, 5.0)));
    }

    #[test]
    fn hull_helpers_and_pill_colors() {
        let sq = [pos2(0.0, 0.0), pos2(10.0, 0.0), pos2(10.0, 10.0), pos2(0.0, 10.0)];
        assert!(point_in_convex(&sq, pos2(5.0, 5.0)));
        assert!(!point_in_convex(&sq, pos2(15.0, 5.0)));
        assert_eq!(left_edge_at(&sq, 4.0), Some(0.0));
        assert_eq!(left_edge_at(&sq, 20.0), None);
        let (bg, fg) = pill_colors(Theme::Ljust, Color32::from_rgb(200, 200, 200));
        assert!(bg.r() > 200 && fg.r() < 120, "ljus pill, mörk text");
        assert_eq!(
            pill_colors(Theme::HögKontrast, Color32::RED),
            (Color32::BLACK, Color32::WHITE)
        );
    }
}
