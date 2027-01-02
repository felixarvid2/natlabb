//! Export av topologin som en fristående SVG-bild (ritad i samma stil som
//! ritytan), och en liten PNG-kodare för skärmdumpar.
//!
//! `to_svg` ritar noder där `Node::pos` säger, så kör `layout::auto_layout`
//! först om ritningen är rörig. Någon `to_png` som ritar SVG finns inte:
//! det kräver en rasteriserare (resvg/tiny-skia) som inte finns bland
//! beroendena. GUI:t tar i stället en skärmdump av ritytan och kodar den med
//! `encode_png_rgba` (inga beroenden, okomprimerad PNG).

use std::collections::BTreeSet;
use std::fmt::Write;

use crate::addressing;
use crate::i18n::tr;
use crate::layout;
use crate::model::{Endpoint, Link, Node, NodeId, NodeKind, Topology, VlanMode, Vxlan};
use crate::overview::{self, GroupKind};

/// Färgtema för bilden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SvgTheme {
    #[default]
    Dark,
    Light,
    HighContrast,
}

#[derive(Clone, Debug)]
pub struct SvgOpts {
    /// IP-adresser vid länkändarna (och under VM:ar).
    pub show_ips: bool,
    /// Gränssnittsnamn vid länkändarna.
    pub show_ifaces: bool,
    /// Hullar för nät och VLAN bakom noderna.
    pub groups: bool,
    pub theme: SvgTheme,
}

impl Default for SvgOpts {
    fn default() -> Self {
        SvgOpts {
            show_ips: true,
            show_ifaces: true,
            groups: true,
            theme: SvgTheme::Dark,
        }
    }
}

/// Färgen för en sorts enhet. Tydligt olika mellan slagen i alla teman.
pub fn kind_rgb(kind: NodeKind, theme: SvgTheme) -> [u8; 3] {
    match theme {
        SvgTheme::Dark => match kind {
            NodeKind::Pc => [120, 155, 255],
            NodeKind::Router => [255, 165, 70],
            NodeKind::Switch => [90, 205, 140],
            NodeKind::OvsSwitch => [185, 140, 255],
            NodeKind::Host => [235, 205, 100],
            NodeKind::Vm => [245, 125, 175],
            NodeKind::External => [175, 190, 200],
            NodeKind::Azure => [0, 150, 235],
            NodeKind::Aws => [240, 110, 75],
            NodeKind::Container => [45, 200, 195],
        },
        SvgTheme::Light => match kind {
            NodeKind::Pc => [40, 80, 200],
            NodeKind::Router => [215, 105, 0],
            NodeKind::Switch => [20, 135, 80],
            NodeKind::OvsSwitch => [120, 60, 205],
            NodeKind::Host => [160, 125, 0],
            NodeKind::Vm => [200, 40, 120],
            NodeKind::External => [95, 110, 125],
            NodeKind::Azure => [0, 100, 180],
            NodeKind::Aws => [175, 60, 25],
            NodeKind::Container => [0, 125, 125],
        },
        SvgTheme::HighContrast => match kind {
            NodeKind::Pc => [90, 150, 255],
            NodeKind::Router => [255, 140, 0],
            NodeKind::Switch => [0, 255, 130],
            NodeKind::OvsSwitch => [220, 120, 255],
            NodeKind::Host => [255, 235, 0],
            NodeKind::Vm => [255, 90, 190],
            NodeKind::External => [255, 255, 255],
            NodeKind::Azure => [0, 220, 255],
            NodeKind::Aws => [255, 95, 55],
            NodeKind::Container => [0, 240, 210],
        },
    }
}

/// Färgerna hullarna växlar mellan (index modulo längden).
pub const GROUP_COLORS: [[u8; 3]; 8] = [
    [80, 160, 255],
    [255, 150, 60],
    [90, 200, 120],
    [200, 120, 255],
    [255, 100, 130],
    [60, 200, 210],
    [220, 200, 60],
    [150, 150, 170],
];

struct Pal {
    bg: &'static str,
    panel: &'static str,
    text: &'static str,
    sub: &'static str,
    link: &'static str,
    trunk: &'static str,
    tunnel: &'static str,
    down: &'static str,
    /// Linjetjocklek på ikoner.
    sw: f32,
}

fn pal(theme: SvgTheme) -> Pal {
    match theme {
        SvgTheme::Dark => Pal {
            bg: "#14171c",
            panel: "#232830",
            text: "#e6e9ee",
            sub: "#9aa3b0",
            link: "#8a93a2",
            trunk: "#c9d1de",
            tunnel: "#7fe3ff",
            down: "#e64b4b",
            sw: 2.5,
        },
        SvgTheme::Light => Pal {
            bg: "#ffffff",
            panel: "#f1f3f6",
            text: "#1c2430",
            sub: "#566070",
            link: "#6b7587",
            trunk: "#2a3342",
            tunnel: "#0a8bb5",
            down: "#c62828",
            sw: 2.5,
        },
        SvgTheme::HighContrast => Pal {
            bg: "#000000",
            panel: "#000000",
            text: "#ffffff",
            sub: "#e0e0e0",
            link: "#ffffff",
            trunk: "#ffffff",
            tunnel: "#00e5ff",
            down: "#ff3030",
            sw: 3.5,
        },
    }
}

fn hex(c: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

/// Gör text säker i XML: `& < > " '` blir entiteter och styrtecken tas bort.
pub fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => o.push(c),
        }
    }
    o
}

/// Ikonens sida, som på ritytan.
const ICON: f32 = 52.0;

/// En enhets ikon ritad runt (0, 0).
fn icon(kind: NodeKind, color: &str, p: &Pal, o: &mut String) {
    let sw = p.sw;
    let panel = p.panel;
    let bg = p.bg;
    match kind {
        NodeKind::Pc => {
            let _ = write!(
                o,
                r#"<rect x="-20" y="-19" width="40" height="27" rx="3" fill="{panel}" stroke="{color}" stroke-width="{sw}"/><rect x="-15" y="-14" width="30" height="17" fill="{color}" fill-opacity="0.28"/><path d="M0 8V16M-11 17H11" stroke="{color}" stroke-width="{sw}" stroke-linecap="round" fill="none"/>"#
            );
        }
        NodeKind::Container => {
            // En container: en kub med ett lock.
            let _ = write!(
                o,
                r#"<rect x="-22" y="-12" width="44" height="28" rx="3" fill="{panel}" stroke="{color}" stroke-width="{sw}"/><path d="M-22-12L-16-20H16L22-12M-8-12V16M8-12V16" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
            );
        }
        NodeKind::Router => {
            let _ = write!(
                o,
                r#"<circle r="22" fill="{panel}" stroke="{color}" stroke-width="{sw}"/><path d="M-14 0H14M-14 0l5-4M-14 0l5 4M14 0l-5-4M14 0l-5 4M0-14V14M0-14l-4 5M0-14l4 5M0 14l-4-5M0 14l4-5" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
            );
        }
        NodeKind::Switch | NodeKind::OvsSwitch => {
            let _ = write!(
                o,
                r#"<rect x="-24" y="-14" width="48" height="28" rx="5" fill="{panel}" stroke="{color}" stroke-width="{sw}"/><path d="M-14-4H14M14-4l-5-4M14-4l-5 4M14 6H-14M-14 6l5-4M-14 6l5 4" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
            );
            if kind == NodeKind::OvsSwitch {
                let _ = write!(
                    o,
                    r#"<rect x="4" y="-27" width="26" height="13" rx="3" fill="{color}"/><text x="17" y="-17" font-size="9" font-weight="bold" text-anchor="middle" fill="{bg}">OVS</text>"#
                );
            }
        }
        NodeKind::Host => {
            let _ = write!(
                o,
                r#"<rect x="-21" y="-21" width="42" height="18" rx="3" fill="{panel}" stroke="{color}" stroke-width="{sw}"/><rect x="-21" y="3" width="42" height="18" rx="3" fill="{panel}" stroke="{color}" stroke-width="{sw}"/><circle cx="-13" cy="-12" r="2.5" fill="{color}"/><circle cx="-13" cy="12" r="2.5" fill="{color}"/><path d="M-5-12H14M-5 12H14" stroke="{color}" stroke-width="2" stroke-linecap="round"/>"#
            );
        }
        NodeKind::Vm => {
            let _ = write!(
                o,
                r#"<rect x="-23" y="-19" width="46" height="38" rx="7" fill="{panel}" stroke="{color}" stroke-width="{sw}" stroke-dasharray="6 4"/><text y="6" font-size="17" font-weight="bold" text-anchor="middle" fill="{color}">VM</text>"#
            );
        }
        NodeKind::External => {
            let _ = write!(
                o,
                r#"<rect x="-19" y="-17" width="38" height="24" rx="2" fill="{panel}" stroke="{color}" stroke-width="{sw}"/><path d="M-12 7V16M-6 7V16M0 7V16M6 7V16M12 7V16" stroke="{color}" stroke-width="3" stroke-linecap="round"/><rect x="-11" y="-11" width="22" height="9" fill="{color}" fill-opacity="0.3"/>"#
            );
        }
        NodeKind::Azure | NodeKind::Aws => {
            let _ = write!(
                o,
                r#"<path d="M-15 15C-26 15-26-3-14-4C-12-17 5-19 9-7C22-9 26 13 13 15Z" fill="{color}" fill-opacity="0.22" stroke="{color}" stroke-width="{sw}" stroke-linejoin="round"/>"#
            );
        }
    }
}

fn is_trunk(t: &Topology, l: &Link) -> bool {
    let ep_trunk = |ep: &Endpoint| {
        matches!(ep.iface.vlan, VlanMode::Trunk(_))
            || !ep.iface.vlans.is_empty()
            || (matches!(ep.iface.vlan, VlanMode::None)
                && t.node(ep.node).is_some_and(|n| n.kind == NodeKind::OvsSwitch)
                && t.node(l.other(ep.node)).is_some_and(|n| n.kind.is_switch()))
    };
    ep_trunk(&l.a) || ep_trunk(&l.b)
}

/// Raderna som ska stå vid en kabeländes gränssnitt.
fn end_labels(t: &Topology, l: &Link, ep: &Endpoint, peer: &Endpoint, o: &SvgOpts) -> Vec<String> {
    let mut lines = Vec::new();
    // VM-/kortsidan har inget eget gränssnitt: namnet hör till andra änden.
    let name = t.placement(ep, peer).map(|p| p.ifname).unwrap_or_default();
    let addrs = addressing::end_addrs_vid(t, l.id, ep.node, None);
    if o.show_ifaces && !name.is_empty() {
        lines.push(name.clone());
    }
    if o.show_ips {
        lines.extend(addrs.iter().take(3).cloned());
        for s in ep.iface.vlans.iter().take(4) {
            let sub = if o.show_ifaces && !name.is_empty() {
                s.name(&name)
            } else {
                format!("VLAN {}", s.vid)
            };
            lines.push(match s.addrs.first() {
                Some(a) => format!("{sub} {a}"),
                None => sub,
            });
        }
    }
    lines
}

/// VXLAN-tunnlar som hör ihop: (nod, nod, vni).
fn tunnels(t: &Topology) -> Vec<(NodeId, NodeId, u32)> {
    let mut all: Vec<(NodeId, &Vxlan)> = Vec::new();
    for n in &t.nodes {
        if n.kind == NodeKind::Host {
            all.extend(n.ns.vxlans.iter().map(|v| (n.id, v)));
        }
        if n.kind.is_switch() {
            all.extend(n.switch.vxlans.iter().map(|v| (n.id, v)));
        }
    }
    let mut out = Vec::new();
    for i in 0..all.len() {
        for j in i + 1..all.len() {
            let (a, b) = (all[i], all[j]);
            if a.0 != b.0
                && a.1.vni == b.1.vni
                && !a.1.local.trim().is_empty()
                && a.1.local.trim() == b.1.remote.trim()
                && a.1.remote.trim() == b.1.local.trim()
            {
                out.push((a.0, b.0, a.1.vni));
            }
        }
    }
    out
}

#[derive(Clone)]
enum Leg {
    Kind(NodeKind),
    Line(&'static str, f32, Option<&'static str>, &'static str),
    Hull(bool),
}

/// Hur mycket ritningen ska glesas ut för att etiketterna i båda ändarna av den
/// kortaste kabeln ska få plats bredvid varandra.
fn spread(t: &Topology) -> f32 {
    let shortest = t
        .links
        .iter()
        .filter_map(|l| {
            let (a, b) = (t.node(l.a.node)?, t.node(l.b.node)?);
            Some((a.pos[0] - b.pos[0]).hypot(a.pos[1] - b.pos[1]))
        })
        .filter(|d| *d > 1.0)
        .fold(f32::MAX, f32::min);
    (200.0 / shortest).clamp(1.0, 1.8)
}

/// Hela topologin som en SVG-bild. Texten är på svenska.
pub fn to_svg(t: &Topology, opts: &SvgOpts) -> String {
    let p = pal(opts.theme);
    let groups = if opts.groups {
        overview::groups(t)
    } else {
        Vec::new()
    };

    // Ritytans utsträckning.
    let zoom = spread(t);
    let (mut min, mut max) = ([f32::MAX; 2], [f32::MIN; 2]);
    for n in &t.nodes {
        for k in 0..2 {
            min[k] = min[k].min(n.pos[k] * zoom);
            max[k] = max[k].max(n.pos[k] * zoom);
        }
    }
    if t.nodes.is_empty() {
        min = [0.0; 2];
        max = [0.0; 2];
    }
    let pad = if groups.is_empty() { 70.0 } else { 100.0 };
    let title_h = if t.name.is_empty() { 0.0 } else { 34.0 };

    // Teckenförklaring: bara det som finns i bilden.
    let has_trunk = t.links.iter().any(|l| is_trunk(t, l));
    let tun: Vec<(NodeId, NodeId, String)> = tunnels(t)
        .into_iter()
        .map(|(a, b, vni)| (a, b, format!("VXLAN {vni}")))
        .chain(crate::gre::overlays(t))
        .chain(crate::k8s::overlays(t))
        .collect();
    let has_tunnel = !tun.is_empty() || t.nodes.iter().any(|n| n.kind.is_cloud());
    let has_down = t.links.iter().any(|l| !l.a.iface.up || !l.b.iface.up);
    let mut legend: Vec<Leg> = NodeKind::ALL
        .iter()
        .filter(|k| t.nodes.iter().any(|n| n.kind == **k))
        .map(|k| Leg::Kind(*k))
        .collect();
    legend.push(Leg::Line(tr("Kabel"), 2.5, None, p.link));
    if has_trunk {
        legend.push(Leg::Line(tr("Trunk"), 5.0, None, p.trunk));
    }
    if has_tunnel {
        legend.push(Leg::Line(
            tr("Tunnel (VXLAN, WireGuard, GRE)"),
            2.5,
            Some("7 5"),
            p.tunnel,
        ));
    }
    if has_down {
        legend.push(Leg::Line(tr("Gränssnitt nere"), 2.5, Some("3 3"), p.down));
    }
    if groups.iter().any(|g| g.kind == GroupKind::Subnet) {
        legend.push(Leg::Hull(false));
    }
    if groups.iter().any(|g| g.kind == GroupKind::Vlan) {
        legend.push(Leg::Hull(true));
    }
    let col_w = 190.0;
    let graph_w = max[0] - min[0] + 2.0 * pad;
    let width = graph_w.max(4.0 * col_w + 20.0);
    let cols = (((width - 20.0) / col_w).floor() as usize).max(1);
    let legend_h = legend.len().div_ceil(cols) as f32 * 34.0 + 30.0;
    let graph_h = max[1] - min[1] + 2.0 * pad;
    let height = title_h + graph_h + legend_h;
    // Centrera ritningen i bredd.
    let ox = pad + (width - graph_w) / 2.0 - min[0];
    let oy = title_h + pad - min[1];
    let pos = |n: &Node| (n.pos[0] * zoom + ox, n.pos[1] * zoom + oy);

    let mut o = String::new();
    let _ = write!(
        o,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="{w:.0}" height="{h:.0}" viewBox="0 0 {w:.0} {h:.0}" font-family="sans-serif">
<title>{title}</title>
<rect width="100%" height="100%" fill="{bg}"/>
"#,
        w = width,
        h = height,
        title = xml_escape(if t.name.is_empty() { "Nätlabb" } else { &t.name }),
        bg = p.bg
    );
    if !t.name.is_empty() {
        let _ = writeln!(
            o,
            r#"<text x="18" y="26" font-size="18" font-weight="bold" fill="{}">{}</text>"#,
            p.text,
            xml_escape(&t.name)
        );
    }
    if t.nodes.is_empty() {
        let _ = writeln!(
            o,
            r#"<text x="{}" y="{}" font-size="14" text-anchor="middle" fill="{}">{}</text>"#,
            width / 2.0,
            title_h + graph_h / 2.0,
            p.sub,
            tr("Tom topologi")
        );
    }

    // Hullar bakom allt. Nät som börjar på samma ställe får namnen efter varandra.
    let mut taken: Vec<[f32; 3]> = Vec::new();
    for g in &groups {
        let pts: Vec<[f32; 2]> = g
            .nodes
            .iter()
            .filter_map(|id| t.node(*id))
            .map(|n| {
                let (x, y) = pos(n);
                [x, y]
            })
            .collect();
        if pts.len() < 2 {
            continue;
        }
        let vlan = g.kind == GroupKind::Vlan;
        let hull = layout::hull(&pts, if vlan { 50.0 } else { 40.0 });
        let c = hex(GROUP_COLORS[g.color_idx % GROUP_COLORS.len()]);
        let points: Vec<String> = hull.iter().map(|q| format!("{:.1},{:.1}", q[0], q[1])).collect();
        let _ = writeln!(
            o,
            r#"<polygon points="{}" fill="{c}" fill-opacity="{}" stroke="{c}" stroke-opacity="0.8" stroke-width="{}" stroke-linejoin="round"{}/>"#,
            points.join(" "),
            if vlan { "0.06" } else { "0.11" },
            if vlan { 2.0 } else { 1.5 },
            if vlan { r#" stroke-dasharray="10 6""# } else { "" }
        );
        let minx = hull.iter().map(|q| q[0]).fold(f32::MAX, f32::min);
        let top = hull.iter().map(|q| q[1]).fold(f32::MAX, f32::min);
        let bottom = hull.iter().map(|q| q[1]).fold(f32::MIN, f32::max);
        // Näten märks ovanför hullet, VLAN under det, så att etiketterna inte krockar med noderna.
        let ly = if vlan { bottom + 14.0 } else { top - 6.0 };
        let mut lx = minx + 12.0;
        let w = g.label.chars().count() as f32 * 7.2;
        while let Some(q) = taken
            .iter()
            .find(|q| (q[2] - ly).abs() < 13.0 && lx < q[1] && lx + w > q[0])
        {
            lx = q[1] + 8.0;
        }
        taken.push([lx, lx + w, ly]);
        let _ = writeln!(
            o,
            r#"<text x="{:.1}" y="{:.1}" font-size="12" font-weight="bold" fill="{c}">{}</text>"#,
            lx,
            ly,
            xml_escape(&g.label)
        );
    }

    // Länkar.
    let mut labels = String::new();
    let bonds = crate::bond::groups(t);
    for (li, l) in t.links.iter().enumerate() {
        let (Some(na), Some(nb)) = (t.node(l.a.node), t.node(l.b.node)) else {
            continue;
        };
        let (mut a, mut b) = (pos(na), pos(nb));
        // Flera kablar mellan samma enheter ritas bredvid varandra.
        let same = |x: &Link| {
            (x.a.node == l.a.node && x.b.node == l.b.node) || (x.a.node == l.b.node && x.b.node == l.a.node)
        };
        let count = t.links.iter().filter(|x| same(x)).count();
        if count > 1 {
            let k = t.links[..li].iter().filter(|x| same(x)).count();
            let gap = (34.0 * (count as f32 - 1.0)).min(ICON) / (count as f32 - 1.0);
            let off = (k as f32 - (count as f32 - 1.0) / 2.0) * gap;
            // Samma riktning på tvären oavsett vilken ände kabeln drogs från.
            let turned = l.a.node > l.b.node;
            let (dx, dy) = (b.0 - a.0, b.1 - a.1);
            let len = dx.hypot(dy).max(1.0) * if turned { -1.0 } else { 1.0 };
            let (nx, ny) = (-dy / len * off, dx / len * off);
            a = (a.0 + nx, a.1 + ny);
            b = (b.0 + nx, b.1 + ny);
        }
        let down = !l.a.iface.up || !l.b.iface.up;
        let tunnel = na.kind.is_cloud() || nb.kind.is_cloud();
        let (color, w, dash) = if down {
            (p.down, 2.5, Some("3 3"))
        } else if tunnel {
            (p.tunnel, 2.5, Some("7 5"))
        } else if is_trunk(t, l) {
            (p.trunk, 5.0, None)
        } else {
            (p.link, 2.5, None)
        };
        let _ = writeln!(
            o,
            r#"<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{color}" stroke-width="{w}" stroke-linecap="round"{}/>"#,
            a.0,
            a.1,
            b.0,
            b.1,
            dash.map(|d| format!(r#" stroke-dasharray="{d}""#))
                .unwrap_or_default()
        );
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = (dx * dx + dy * dy).sqrt().max(1.0);
        let (ux, uy) = (dx / len, dy / len);
        for (ep, peer, from, sign) in [(&l.a, &l.b, a, 1.0f32), (&l.b, &l.a, b, -1.0)] {
            let lines = end_labels(t, l, ep, peer, opts);
            let d = (ICON / 2.0 + 40.0).min(len / 2.0);
            let (cx, cy) = (from.0 + ux * d * sign, from.1 + uy * d * sign);
            if let Some(chars) = lines.iter().map(|x| x.chars().count()).max() {
                let (w, h) = (chars as f32 * 5.4 + 4.0, lines.len() as f32 * 11.5 + 1.0);
                let _ = writeln!(
                    labels,
                    r#"<rect x="{:.1}" y="{:.1}" width="{w:.1}" height="{h:.1}" rx="3" fill="{}" fill-opacity="0.85"/>"#,
                    cx - w / 2.0,
                    cy - h / 2.0,
                    p.bg
                );
            }
            for (i, line) in lines.iter().enumerate() {
                let _ = writeln!(
                    labels,
                    r#"<text x="{:.1}" y="{:.1}" font-size="10" text-anchor="middle" fill="{}" stroke="{}" stroke-width="3" paint-order="stroke" stroke-linejoin="round">{}</text>"#,
                    cx,
                    cy + 4.0 + (i as f32 - (lines.len() as f32 - 1.0) / 2.0) * 11.5,
                    p.sub,
                    p.bg,
                    xml_escape(line)
                );
            }
        }
    }
    // Bondets läge mitt mellan kablarna.
    for g in &bonds {
        let (Some(na), Some(nb)) = (t.node(g.a), t.node(g.b)) else {
            continue;
        };
        // Mot två switchar: mitt mellan enheten och de två.
        let (a, mut b) = (pos(na), pos(nb));
        let mut label = tr(g.mode.label()).to_string();
        if let Some(second) = g.second.and_then(|n| t.node(n)) {
            let c = pos(second);
            b = ((b.0 + c.0) / 2.0, (b.1 + c.1) / 2.0);
            label.push_str(tr(", två switchar"));
        }
        let _ = writeln!(
            labels,
            r#"<text x="{:.1}" y="{:.1}" font-size="10" font-weight="bold" text-anchor="middle" fill="{}" stroke="{}" stroke-width="3" paint-order="stroke">{}</text>"#,
            (a.0 + b.0) / 2.0,
            (a.1 + b.1) / 2.0 + 4.0,
            p.text,
            p.bg,
            label
        );
    }
    // VXLAN-tunnlar mellan värdar och switchar.
    for (a, b, label) in &tun {
        let (Some(na), Some(nb)) = (t.node(*a), t.node(*b)) else {
            continue;
        };
        let (pa, pb) = (pos(na), pos(nb));
        let (dx, dy) = (pb.0 - pa.0, pb.1 - pa.1);
        let len = (dx * dx + dy * dy).sqrt().max(1.0);
        let bend = (len * 0.18).min(70.0);
        let (cx, cy) = (
            (pa.0 + pb.0) / 2.0 - dy / len * bend,
            (pa.1 + pb.1) / 2.0 + dx / len * bend,
        );
        let _ = writeln!(
            o,
            r#"<path d="M{:.1} {:.1}Q{:.1} {:.1} {:.1} {:.1}" fill="none" stroke="{}" stroke-width="2.5" stroke-dasharray="7 5" stroke-linecap="round"/>"#,
            pa.0, pa.1, cx, cy, pb.0, pb.1, p.tunnel
        );
        let _ = writeln!(
            labels,
            r#"<text x="{:.1}" y="{:.1}" font-size="10" font-weight="bold" text-anchor="middle" fill="{}" stroke="{}" stroke-width="3" paint-order="stroke">{}</text>"#,
            (pa.0 + 2.0 * cx + pb.0) / 4.0,
            (pa.1 + 2.0 * cy + pb.1) / 4.0,
            p.tunnel,
            p.bg,
            xml_escape(label)
        );
    }

    // Noder.
    for n in &t.nodes {
        let (x, y) = pos(n);
        let color = hex(kind_rgb(n.kind, opts.theme));
        let _ = write!(o, r#"<g transform="translate({x:.1} {y:.1})">"#);
        icon(n.kind, &color, &p, &mut o);
        o.push_str("</g>\n");
        let _ = writeln!(
            o,
            r#"<text x="{x:.1}" y="{:.1}" font-size="13" font-weight="bold" text-anchor="middle" fill="{}">{}</text>"#,
            y + ICON / 2.0 + 15.0,
            p.text,
            xml_escape(&n.name)
        );
        // Gästens adresser under namnet för enheter utan eget gränssnitt.
        if opts.show_ips {
            let vm;
            let addrs: &[String] = match n.kind {
                NodeKind::Vm => {
                    vm = crate::vmsys::guest_addrs(t, n);
                    &vm
                }
                NodeKind::Azure => &n.azure.addrs,
                NodeKind::Aws => &n.aws.addrs,
                _ => &[],
            };
            for (i, a) in addrs.iter().take(3).enumerate() {
                let _ = writeln!(
                    o,
                    r#"<text x="{x:.1}" y="{:.1}" font-size="10" text-anchor="middle" fill="{}">{}</text>"#,
                    y + ICON / 2.0 + 28.0 + i as f32 * 11.5,
                    p.sub,
                    xml_escape(a)
                );
            }
        }
    }
    o.push_str(&labels);

    // Teckenförklaring.
    let ly = title_h + graph_h;
    let _ = writeln!(
        o,
        r#"<line x1="14" y1="{ly:.1}" x2="{:.1}" y2="{ly:.1}" stroke="{}" stroke-opacity="0.4"/>"#,
        width - 14.0,
        p.sub
    );
    for (i, item) in legend.iter().enumerate() {
        let cx = 20.0 + (i % cols) as f32 * col_w;
        let cy = ly + 26.0 + (i / cols) as f32 * 34.0;
        match item {
            Leg::Kind(k) => {
                let color = hex(kind_rgb(*k, opts.theme));
                let _ = write!(
                    o,
                    r#"<g transform="translate({:.1} {cy:.1}) scale(0.6)">"#,
                    cx + 16.0
                );
                icon(*k, &color, &p, &mut o);
                let _ = writeln!(
                    o,
                    r#"</g><text x="{:.1}" y="{:.1}" font-size="12" fill="{}">{}</text>"#,
                    cx + 40.0,
                    cy + 4.0,
                    p.text,
                    xml_escape(tr(k.label()))
                );
            }
            Leg::Line(label, w, dash, color) => {
                let _ = writeln!(
                    o,
                    r#"<line x1="{cx:.1}" y1="{cy:.1}" x2="{:.1}" y2="{cy:.1}" stroke="{color}" stroke-width="{w}" stroke-linecap="round"{}/><text x="{:.1}" y="{:.1}" font-size="12" fill="{}">{}</text>"#,
                    cx + 30.0,
                    dash.map(|d| format!(r#" stroke-dasharray="{d}""#))
                        .unwrap_or_default(),
                    cx + 40.0,
                    cy + 4.0,
                    p.text,
                    xml_escape(label)
                );
            }
            Leg::Hull(vlan) => {
                let c = hex(GROUP_COLORS[usize::from(*vlan)]);
                let _ = writeln!(
                    o,
                    r#"<rect x="{cx:.1}" y="{:.1}" width="30" height="16" rx="4" fill="{c}" fill-opacity="0.15" stroke="{c}" stroke-width="1.5"{}/><text x="{:.1}" y="{:.1}" font-size="12" fill="{}">{}</text>"#,
                    cy - 8.0,
                    if *vlan { r#" stroke-dasharray="5 3""# } else { "" },
                    cx + 40.0,
                    cy + 4.0,
                    p.text,
                    tr(if *vlan { "VLAN" } else { "Nät (subnät)" })
                );
            }
        }
    }
    o.push_str("</svg>\n");
    o
}

/// Slagen som finns i topologin (för tester och teckenförklaring).
pub fn kinds_in(t: &Topology) -> BTreeSet<&'static str> {
    t.nodes.iter().map(|n| n.kind.label()).collect()
}

// ---------- PNG ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend(kind);
    out.extend(data);
    let crc = crc32(&out[start..]);
    out.extend(crc.to_be_bytes());
}

/// Kodar en bild (`rgba` = 4 byte per pixel, rad för rad uppifrån) som PNG.
/// Utan komprimering (deflate-block av typen "stored"), så filerna blir stora
/// men kodaren behöver inget annat än standardbiblioteket. `None` om storleken
/// inte stämmer med datan.
pub fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || rgba.len() != width as usize * height as usize * 4 {
        return None;
    }
    let stride = width as usize * 4;
    let mut raw = Vec::with_capacity((stride + 1) * height as usize);
    for row in rgba.chunks(stride) {
        raw.push(0); // filter: ingen
        raw.extend(row);
    }
    let mut z = vec![0x78, 0x01];
    let mut blocks = raw.chunks(65535).peekable();
    while let Some(b) = blocks.next() {
        z.push(u8::from(blocks.peek().is_none()));
        z.extend((b.len() as u16).to_le_bytes());
        z.extend((!(b.len() as u16)).to_le_bytes());
        z.extend(b);
    }
    z.extend(adler32(&raw).to_be_bytes());

    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::new();
    ihdr.extend(width.to_be_bytes());
    ihdr.extend(height.to_be_bytes());
    ihdr.extend([8, 6, 0, 0, 0]); // 8 bitar, RGBA, standardmetoder, ingen interlace
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates;

    /// Minimal kontroll av välformad XML: taggar nästlas rätt, attribut har
    /// citationstecken, och `&` bara förekommer som entitet.
    fn check_xml(s: &str) {
        let mut stack: Vec<String> = Vec::new();
        let mut rest = s;
        let mut roots = 0;
        while let Some(i) = rest.find('<') {
            let text = &rest[..i];
            assert!(!text.contains('>'), "lös > i texten: {text:?}");
            check_entities(text);
            let tail = &rest[i + 1..];
            if let Some(r) = tail.strip_prefix('?') {
                let e = r.find("?>").expect("oavslutad deklaration");
                rest = &r[e + 2..];
                continue;
            }
            let e = tail.find('>').expect("oavslutad tagg");
            let tag = &tail[..e];
            rest = &tail[e + 1..];
            if let Some(name) = tag.strip_prefix('/') {
                assert_eq!(stack.pop().as_deref(), Some(name.trim()), "felaktig nästling");
                continue;
            }
            let self_close = tag.ends_with('/');
            let body = tag.trim_end_matches('/');
            let name = body.split_whitespace().next().expect("tom tagg");
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ':'),
                "konstigt taggnamn {name:?}"
            );
            assert_eq!(body.matches('"').count() % 2, 0, "ojämna citationstecken: {body}");
            assert!(!body.contains('<'));
            for (k, v) in body.split('"').enumerate() {
                if k % 2 == 1 {
                    check_entities(v);
                }
            }
            if stack.is_empty() {
                roots += 1;
            }
            if !self_close {
                stack.push(name.to_string());
            }
        }
        check_entities(rest);
        assert!(stack.is_empty(), "oavslutade taggar: {stack:?}");
        assert_eq!(roots, 1, "ska ha exakt ett rotelement");
    }

    fn check_entities(s: &str) {
        let mut it = s.split('&');
        it.next();
        for part in it {
            let e = part.find(';').unwrap_or_else(|| panic!("rå & före {part:?}"));
            let ent = &part[..e];
            assert!(
                matches!(ent, "amp" | "lt" | "gt" | "quot" | "apos") || ent.starts_with('#'),
                "okänd entitet &{ent};"
            );
        }
    }

    #[test]
    fn alla_mallar_ger_valformad_svg_med_alla_namn() {
        for theme in [SvgTheme::Dark, SvgTheme::Light, SvgTheme::HighContrast] {
            for tpl in templates::all() {
                let t = (tpl.build)();
                let svg = to_svg(
                    &t,
                    &SvgOpts {
                        theme,
                        ..Default::default()
                    },
                );
                check_xml(&svg);
                for n in &t.nodes {
                    assert!(svg.contains(&xml_escape(&n.name)), "{} saknar {}", tpl.id, n.name);
                }
                assert!(svg.starts_with("<?xml"));
            }
        }
    }

    #[test]
    fn kablarna_i_ett_bond_ritas_var_for_sig() {
        let t = crate::templates::all()
            .into_iter()
            .find(|x| x.id == "bond")
            .map(|x| (x.build)())
            .unwrap();
        let svg = to_svg(&t, &SvgOpts::default());
        assert!(svg.contains("LACP (802.3ad)") && svg.contains("aktiv/reserv"));
        let mut lines: Vec<&str> = svg
            .lines()
            .filter(|l| {
                l.starts_with("<line") && l.contains(r#"stroke-width="2.5" stroke-linecap="round"/>"#)
            })
            .filter(|l| !l.contains("<text"))
            .collect();
        let all = lines.len();
        assert_eq!(all, t.links.len());
        lines.sort_unstable();
        lines.dedup();
        assert_eq!(lines.len(), all, "två kablar ligger på varandra");
    }

    #[test]
    fn text_escapas() {
        let mut t = (templates::all().remove(0).build)();
        t.name = "Labb <1> & \"co\" 'x'".into();
        t.nodes[0].name = "a<b>&c".into();
        let svg = to_svg(&t, &SvgOpts::default());
        check_xml(&svg);
        assert!(svg.contains("a&lt;b&gt;&amp;c"));
        assert!(!svg.contains("a<b>"));
        assert!(svg.contains("Labb &lt;1&gt; &amp; &quot;co&quot; &apos;x&apos;"));
        assert_eq!(xml_escape("a\u{1}b"), "ab");
    }

    #[test]
    fn alternativ_styr_innehallet() {
        let t = (templates::all().remove(0).build)();
        let full = to_svg(&t, &SvgOpts::default());
        assert!(full.contains("192.168.10.1/24"));
        assert!(full.contains("eth0"));
        let bare = to_svg(
            &t,
            &SvgOpts {
                show_ips: false,
                show_ifaces: false,
                groups: false,
                theme: SvgTheme::Light,
            },
        );
        check_xml(&bare);
        assert!(!bare.contains("192.168.10.1"));
        assert!(!bare.contains(">eth0<"));
        assert!(!bare.contains("<polygon"));
        assert!(full.contains("<polygon"));
    }

    #[test]
    fn tunnel_trunk_och_alla_slag() {
        let t = (templates::all()
            .into_iter()
            .find(|t| t.id == "02a")
            .unwrap()
            .build)();
        let svg = to_svg(&t, &SvgOpts::default());
        assert!(svg.contains("stroke-dasharray"));
        let t = (templates::all()
            .into_iter()
            .find(|t| t.id == "nordvik")
            .unwrap()
            .build)();
        let svg = to_svg(&t, &SvgOpts::default());
        check_xml(&svg);
        assert!(svg.contains("Trunk"));
        // Varje slag har en egen ikon: ritar alla tio utan fel.
        let mut t = Topology::default();
        for (i, k) in NodeKind::ALL.iter().enumerate() {
            t.add_node(*k, [i as f32 * 120.0, 0.0]);
        }
        let svg = to_svg(&t, &SvgOpts::default());
        check_xml(&svg);
        assert!(svg.contains("OVS") && svg.contains(">VM<"));
        assert_eq!(kinds_in(&t).len(), 10);
    }

    #[test]
    fn tom_topologi() {
        let svg = to_svg(&Topology::default(), &SvgOpts::default());
        check_xml(&svg);
        assert!(svg.contains("Tom topologi"));
    }

    #[test]
    fn slagen_har_olika_farger() {
        for theme in [SvgTheme::Dark, SvgTheme::Light, SvgTheme::HighContrast] {
            let set: BTreeSet<[u8; 3]> = NodeKind::ALL.iter().map(|k| kind_rgb(*k, theme)).collect();
            assert_eq!(set.len(), NodeKind::ALL.len());
        }
    }

    #[test]
    fn png_ar_giltig() {
        let (w, h) = (3u32, 2u32);
        let px: Vec<u8> = (0..w * h * 4).map(|i| i as u8).collect();
        let png = encode_png_rgba(w, h, &px).unwrap();
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let mut i = 8;
        let mut idat = Vec::new();
        let mut kinds = Vec::new();
        while i < png.len() {
            let len = u32::from_be_bytes(png[i..i + 4].try_into().unwrap()) as usize;
            let body = &png[i + 4..i + 8 + len];
            let crc = u32::from_be_bytes(png[i + 8 + len..i + 12 + len].try_into().unwrap());
            assert_eq!(crc, crc32(body));
            kinds.push(String::from_utf8_lossy(&body[..4]).to_string());
            if &body[..4] == b"IDAT" {
                idat.extend(&body[4..]);
            }
            if &body[..4] == b"IHDR" {
                assert_eq!(u32::from_be_bytes(body[4..8].try_into().unwrap()), w);
                assert_eq!(u32::from_be_bytes(body[8..12].try_into().unwrap()), h);
            }
            i += 12 + len;
        }
        assert_eq!(kinds, ["IHDR", "IDAT", "IEND"]);
        // Packa upp de okomprimerade blocken och jämför.
        assert_eq!(&idat[..2], &[0x78, 0x01]);
        let mut raw = Vec::new();
        let mut j = 2;
        loop {
            let last = idat[j] & 1 == 1;
            let len = u16::from_le_bytes([idat[j + 1], idat[j + 2]]) as usize;
            assert_eq!(u16::from_le_bytes([idat[j + 3], idat[j + 4]]), !(len as u16));
            raw.extend(&idat[j + 5..j + 5 + len]);
            j += 5 + len;
            if last {
                break;
            }
        }
        assert_eq!(
            u32::from_be_bytes(idat[j..j + 4].try_into().unwrap()),
            adler32(&raw)
        );
        let rows: Vec<&[u8]> = raw.chunks(1 + 4 * w as usize).collect();
        assert_eq!(rows.len(), h as usize);
        assert!(rows.iter().all(|r| r[0] == 0));
        let flat: Vec<u8> = rows.iter().flat_map(|r| r[1..].iter().copied()).collect();
        assert_eq!(flat, px);
        assert!(encode_png_rgba(2, 2, &[0; 3]).is_none());
        assert!(encode_png_rgba(0, 2, &[]).is_none());
    }

    #[test]
    fn png_kontrollsummor_kanda_varden() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn stor_bild_far_flera_block() {
        let (w, h) = (200u32, 200u32); // 160 kB > 65535
        let png = encode_png_rgba(w, h, &vec![7u8; (w * h * 4) as usize]).unwrap();
        assert!(png.len() > 160_000);
    }
}
