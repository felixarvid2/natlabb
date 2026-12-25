//! Nätverksöversikten i appen: sammanfattning och grupper (cachade per ändring), trafik- och
//! VM-statistik från avläsningsrundorna, temat, ordna automatiskt och export som SVG/PNG.
//!
//! Panelen (`gui::overview_win`) ritar bara; den här modulen äger tillståndet och utför åtgärderna.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use super::*;
use crate::export::{self, SvgOpts};
use crate::gui::overview_win::{
    OverviewAction, OverviewPanel, OverviewStats, StatIface, Theme, VmRow, apply_theme,
};
use crate::inspect::{LinkInfo, LiveState};
use crate::layout::{self, LayoutOpts};
use crate::overview::{self as netov, Group, Summary};
use crate::stats::{self, CpuTracker, IfCounters, RateTracker};

/// Hur många mätpunkter graferna sparar (en per sekund).
const HISTORY: usize = 60;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Svg,
    Png,
}

/// Dialogen Exportera bild.
struct ExportDlg {
    format: Format,
    path: String,
    show_ips: bool,
    show_ifaces: bool,
    groups: bool,
}

/// Skärmdump till PNG: fönstren göms en stund så att de inte täcker ritytan.
enum Shot {
    None,
    /// Väntar några bilder på att fönstren ska ha försvunnit.
    Hide(u8, PathBuf),
    Waiting(PathBuf, std::sync::mpsc::Receiver<Arc<egui::ColorImage>>),
}

pub(super) struct OvState {
    pub(super) panel: OverviewPanel,
    /// Räknas upp när ritningen eller nätets status ändrats; cachen gäller en `rev`.
    rev: u64,
    seen: Option<Topology>,
    summary: Option<(u64, Summary)>,
    pub(super) groups: Option<(u64, Vec<Group>)>,
    ifaces: Vec<StatIface>,
    rates: RateTracker,
    cpu: CpuTracker,
    vm_hist: HashMap<NodeId, VecDeque<f32>>,
    vm_rows: Vec<VmRow>,
    status_sig: u64,
    last_sel: Selection,
    had_applied: bool,
    export: Option<ExportDlg>,
    shot: Shot,
}

impl Default for OvState {
    fn default() -> Self {
        OvState {
            panel: OverviewPanel::new(),
            rev: 1,
            seen: None,
            summary: None,
            groups: None,
            ifaces: Vec::new(),
            rates: RateTracker::new(HISTORY),
            cpu: CpuTracker::new(),
            vm_hist: HashMap::new(),
            vm_rows: Vec::new(),
            status_sig: 0,
            last_sel: Selection::None,
            had_applied: false,
            export: None,
            shot: Shot::None,
        }
    }
}

impl App {
    /// Det effektiva temat: det valda, annars mörkt/ljust enligt gamla inställningen.
    pub(super) fn theme(&self) -> Theme {
        self.prefs.theme.unwrap_or(if self.prefs.dark {
            Theme::Mörkt
        } else {
            Theme::Ljust
        })
    }

    /// Slår på temat när det ändrats (första bilden och efter val i menyn eller panelen).
    pub(super) fn ov_theme(&mut self, ctx: &egui::Context) {
        let th = self.theme();
        if self.theme_applied != Some(th) {
            apply_theme(ctx, th);
            self.prefs.dark = th.is_dark();
            self.canvas.theme = th;
            self.ov.panel.theme = th;
            self.theme_applied = Some(th);
        }
    }

    // -----------------------------------------------------------------------
    // Cache och statistik

    /// Anropas varje bild: håller reda på ändringar, rensar statistik när nätet rivits.
    fn ov_track(&mut self) {
        if self.ov.seen.as_ref() != Some(&self.topo) {
            self.ov.seen = Some(self.topo.clone());
            self.ov.rev += 1;
        }
        let has = self.applied.is_some();
        if self.ov.had_applied && !has {
            self.ov.rates.clear();
            self.ov.vm_hist.clear();
            self.ov.vm_rows.clear();
            self.ov.status_sig = 0;
            self.ov.rev += 1;
        }
        self.ov.had_applied = has;
    }

    fn ov_live(&self) -> Option<LiveState> {
        self.applied.as_ref()?;
        if self.status.is_empty() {
            return None;
        }
        let mut live = LiveState::default();
        for ((ns, name), st) in &self.status {
            let up = st.admin_up && (st.operstate == "UP" || st.operstate == "UNKNOWN");
            live.ns
                .entry(ns.clone().unwrap_or_default())
                .or_default()
                .links
                .push(LinkInfo {
                    name: name.clone(),
                    admin_up: st.admin_up,
                    oper_up: up,
                    mtu: st.mtu,
                    mac: st.mac.clone(),
                    ..Default::default()
                });
        }
        Some(live)
    }

    /// Kasta den sparade summeringen (larmen har ändrats).
    pub(super) fn ov_changed(&mut self) {
        self.ov.rev += 1;
    }

    fn ov_refresh(&mut self) {
        let rev = self.ov.rev;
        if self.ov.panel.open && self.ov.summary.as_ref().is_none_or(|(r, _)| *r != rev) {
            let live = self.ov_live();
            let s = netov::summary(&self.topo, live.as_ref(), &self.problems_and_alarms());
            self.ov.summary = Some((rev, s));
            // Gränssnitten som går att välja för trafikgrafer: de som finns i det byggda nätet.
            self.ov.ifaces.clear();
            if let Some(a) = &self.applied {
                for l in &a.links {
                    for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                        if let Some(p) = a.placement(ep, peer) {
                            self.ov.ifaces.push(StatIface {
                                node: ep.node,
                                ns: p.ns,
                                name: p.ifname,
                            });
                        }
                    }
                }
            }
        }
        if self.canvas.show_groups && self.ov.groups.as_ref().is_none_or(|(r, _)| *r != rev) {
            self.ov.groups = Some((rev, netov::groups(&self.topo)));
        }
    }

    /// Anropas när en avläsningsrunda är klar (`finish_round`): matar trafikmätaren och
    /// VM-lasten medan panelen är öppen, och uppdaterar sammanfattningen om läget ändrats.
    pub(super) fn ov_after_poll(&mut self) {
        if !self.ov.panel.open {
            return;
        }
        let now = Instant::now();
        let mut by_ns: BTreeMap<Option<String>, Vec<IfCounters>> = BTreeMap::new();
        let mut sig: Vec<(&Option<String>, &String, &String, bool)> = Vec::new();
        for ((ns, name), st) in &self.status {
            by_ns.entry(ns.clone()).or_default().push(IfCounters {
                name: name.clone(),
                rx_bytes: st.rx_bytes,
                tx_bytes: st.tx_bytes,
                rx_packets: st.rx_packets,
                tx_packets: st.tx_packets,
                ..Default::default()
            });
            sig.push((ns, name, &st.operstate, st.admin_up));
        }
        for (ns, c) in &by_ns {
            self.ov.rates.feed(ns.as_deref(), now, c);
        }
        sig.sort();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        sig.hash(&mut h);
        let sig = h.finish();
        if sig != self.ov.status_sig {
            self.ov.status_sig = sig;
            self.ov.rev += 1;
        }

        // VM: CPU och minne ur /proc för varje körande QEMU.
        let vms: Vec<(NodeId, String)> = self
            .topo
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Vm)
            .map(|n| (n.id, n.name.clone()))
            .collect();
        self.ov.vm_rows.clear();
        if !vms.is_empty() {
            let pids = stats::find_qemu_pids();
            let live: Vec<u32> = pids.values().copied().collect();
            self.ov.cpu.retain(&live);
            for (id, name) in vms {
                let st = pids.get(&name).and_then(|p| self.ov.cpu.sample(*p));
                let hist = self.ov.vm_hist.entry(id).or_default();
                if let Some(s) = st {
                    hist.push_back(s.cpu_percent);
                    while hist.len() > HISTORY {
                        hist.pop_front();
                    }
                }
                self.ov.vm_rows.push(VmRow {
                    node: id,
                    stats: st,
                    cpu_history: hist.iter().copied().collect(),
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // Fönstret och åtgärderna

    /// Fönstret Nätverksöversikt, exportdialogen och skärmdumpen. Anropas sist i `ui()`.
    pub(super) fn overview_windows(&mut self, ctx: &egui::Context) {
        self.ov_track();
        self.ov_refresh();
        self.shot_tick(ctx);
        let hide = !matches!(self.ov.shot, Shot::None);
        // Skärmdumpen ska bara visa ritningen: inga tips och inga notiser.
        self.canvas.hide_hints = hide;
        if hide {
            self.toast = None;
        }
        self.ov.panel.show_groups = self.canvas.show_groups;
        self.ov.panel.show_vlans = self.canvas.show_vlans;
        self.ov.panel.ip_labels = self.canvas.show_labels;

        // Markerar du en kabel medan panelen är öppen läggs dess gränssnitt till i graferna.
        if self.canvas.selection != self.ov.last_sel {
            self.ov.last_sel = self.canvas.selection;
            if let (Selection::Link(id), true) = (self.canvas.selection, self.ov.panel.open)
                && let Some(a) = &self.applied
                && let Some(l) = a.link(id)
            {
                for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                    if let Some(p) = a.placement(ep, peer) {
                        self.ov.panel.select_iface(p.ns, p.ifname);
                    }
                }
            }
        }

        if self.ov.panel.open && !hide {
            let rev = self.ov.rev;
            if let Some((_, s)) = self.ov.summary.as_ref().filter(|(r, _)| *r == rev) {
                let st = OverviewStats {
                    rates: self.applied.is_some().then_some(&self.ov.rates),
                    ifaces: &self.ov.ifaces,
                    vms: &self.ov.vm_rows,
                };
                let stats = (self.applied.is_some()).then_some(&st);
                if let Some(a) = self.ov.panel.ui(ctx, s, stats) {
                    self.ov_action(ctx, a);
                }
            }
        }
        if !hide {
            self.export_dialog(ctx);
        }
    }

    fn ov_action(&mut self, ctx: &egui::Context, a: OverviewAction) {
        match a {
            OverviewAction::SelectNode(id) => {
                if self.topo.node(id).is_some() {
                    self.canvas.selection = Selection::Node(id);
                    canvas::scroll_to_node(&mut self.canvas, &self.topo, id, self.canvas_rect);
                }
            }
            OverviewAction::SelectLink(id) => {
                if let Some(l) = self.topo.link(id) {
                    let n = l.a.node;
                    self.canvas.selection = Selection::Link(id);
                    canvas::scroll_to_node(&mut self.canvas, &self.topo, n, self.canvas_rect);
                }
            }
            OverviewAction::ShowGroups(on) => self.canvas.show_groups = on,
            OverviewAction::ShowVlans(on) => self.canvas.show_vlans = on,
            OverviewAction::ToggleIpLabels(on) => self.canvas.show_labels = on,
            OverviewAction::AutoLayout => self.auto_layout(),
            OverviewAction::ExportSvg => self.open_image_export(Format::Svg),
            OverviewAction::ExportPng => self.open_image_export(Format::Png),
            OverviewAction::SetTheme(t) => {
                self.prefs.theme = Some(t);
                self.ov_theme(ctx);
            }
        }
    }

    /// Ordna enheterna automatiskt (ett ångra-steg) och zooma så att allt syns.
    pub(super) fn auto_layout(&mut self) {
        if self.topo.nodes.is_empty() {
            return;
        }
        let z = self.canvas.zoom.max(0.5);
        let r = self.canvas_rect;
        let opts = LayoutOpts {
            width: (r.width() / z).max(600.0),
            height: (r.height() / z).max(400.0),
            ..Default::default()
        };
        let pos = layout::auto_layout(&self.topo, &opts);
        // Ett eget ångra-steg, även om du nyss ändrat något.
        self.last_edit = None;
        for (id, p) in pos {
            if let Some(n) = self.topo.node_mut(id) {
                n.pos = p;
            }
        }
        self.want_fit = true;
        self.toast(tr("Enheterna ordnades. Ångra med Ctrl+Z."));
    }

    fn open_image_export(&mut self, format: Format) {
        let dir = self.script_dir();
        let n = self.topo.name.trim();
        let base = if n.is_empty() {
            "natverk".to_string()
        } else {
            n.chars()
                .map(|c| if c.is_alphanumeric() || c == '-' { c } else { '_' })
                .collect()
        };
        let ext = if format == Format::Svg { "svg" } else { "png" };
        self.ov.export = Some(ExportDlg {
            format,
            path: dir.join(format!("{base}.{ext}")).display().to_string(),
            show_ips: self.canvas.show_labels,
            show_ifaces: self.canvas.show_labels,
            groups: self.canvas.show_groups,
        });
    }

    /// Arkiv: Exportera bild.
    pub(super) fn open_export_image(&mut self) {
        self.open_image_export(Format::Svg);
    }

    fn export_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.ov.export.take() else {
            return;
        };
        let mut go = false;
        let mut cancel = false;
        egui::Window::new(tr("Exportera bild"))
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.horizontal(|ui| {
                    ui.label(tr("Format:"));
                    for (f, label) in [
                        (Format::Svg, tr("SVG (vektor)")),
                        (Format::Png, tr("PNG (skärmdump av ritytan)")),
                    ] {
                        if ui.selectable_label(d.format == f, label).clicked() && d.format != f {
                            d.format = f;
                            let ext = if f == Format::Svg { "svg" } else { "png" };
                            d.path = Path::new(&d.path).with_extension(ext).display().to_string();
                        }
                    }
                });
                ui.label(tr("Sökväg"));
                ui.add(egui::TextEdit::singleline(&mut d.path).desired_width(f32::INFINITY));
                if d.format == Format::Svg {
                    ui.checkbox(&mut d.show_ips, tr("IP-adresser"));
                    ui.checkbox(&mut d.show_ifaces, tr("Gränssnittsnamn"));
                    ui.checkbox(&mut d.groups, tr("Nät och VLAN som grupper"));
                    ui.weak(trf(format!(
                        "Färgtema: {} (samma som ritytan).",
                        self.theme().label()
                    )));
                } else {
                    ui.weak(tr(
                        "Bilden är det som syns på ritytan just nu (zooma och panorera först).",
                    ));
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("Exportera")).clicked() {
                        go = true;
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel {
            return;
        }
        if !go || d.path.trim().is_empty() {
            self.ov.export = Some(d);
            return;
        }
        let path = expand_home(&d.path);
        match d.format {
            Format::Svg => {
                let svg = export::to_svg(
                    &self.topo,
                    &SvgOpts {
                        show_ips: d.show_ips,
                        show_ifaces: d.show_ifaces,
                        groups: d.groups,
                        theme: self.theme().svg(),
                    },
                );
                match std::fs::write(&path, svg) {
                    Ok(()) => self.toast(trf(format!("Sparade {}.", path.display()))),
                    Err(e) => self.message(
                        tr("Kunde inte spara bilden"),
                        format!("{}\n\n{e}", path.display()),
                    ),
                }
            }
            Format::Png => self.ov.shot = Shot::Hide(2, path),
        }
        ctx.request_repaint();
    }

    /// Skärmdumpen: göm fönstren, be om en bild, beskär till ritytan och skriv PNG.
    fn shot_tick(&mut self, ctx: &egui::Context) {
        match std::mem::replace(&mut self.ov.shot, Shot::None) {
            Shot::None => {}
            Shot::Hide(n, path) => {
                ctx.request_repaint();
                if n > 0 {
                    self.ov.shot = Shot::Hide(n - 1, path);
                } else {
                    let (tx, rx) = std::sync::mpsc::channel();
                    let c = ctx.clone();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(
                        move |img| {
                            let _ = tx.send(img);
                            c.request_repaint();
                        },
                    )));
                    self.ov.shot = Shot::Waiting(path, rx);
                }
            }
            Shot::Waiting(path, rx) => match rx.try_recv() {
                Ok(img) => {
                    let ppp = ctx.pixels_per_point();
                    let part = img.region(&self.canvas_rect, Some(ppp));
                    let [w, h] = part.size;
                    match export::encode_png_rgba(w as u32, h as u32, part.as_raw()) {
                        Some(png) => match std::fs::write(&path, png) {
                            Ok(()) => self.toast(trf(format!("Sparade {}.", path.display()))),
                            Err(e) => self.message(
                                tr("Kunde inte spara bilden"),
                                format!("{}\n\n{e}", path.display()),
                            ),
                        },
                        None => self.message(tr("Kunde inte spara bilden"), tr("Skärmdumpen var tom.")),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint();
                    self.ov.shot = Shot::Waiting(path, rx);
                }
                Err(_) => self.message(
                    tr("Kunde inte spara bilden"),
                    tr("Ingen skärmdump kom från fönstret."),
                ),
            },
        }
    }
}
