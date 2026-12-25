//! Nederkanten: konsol, logg, trafikfångst och problem.

use crate::i18n::{tr, trf, trl};
use std::collections::VecDeque;

use eframe::egui::{self, Color32, Key, Modifiers, RichText, TextStyle};

use super::canvas::Selection;
use crate::capture;
use crate::helper::JobId;
use crate::model::{LinkId, NodeId, NodeKind, Topology};
use crate::validate::{Problem, Severity};

/// Så många rader sparas som mest i en konsol eller fångst.
pub const MAX_LINES: usize = 5000;
/// Så många poster sparas som mest i loggen.
pub const MAX_LOG: usize = 5000;

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Tab {
    #[default]
    Console,
    Log,
    Capture,
    Script,
    Problems,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogStatus {
    Running,
    Ok,
    Failed,
    Ignored,
    /// Bara en informationsrad (t.ex. start av en VM).
    Info,
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub key: u64,
    pub line: String,
    pub output: String,
    pub status: LogStatus,
}

/// En konsol för en enhet.
pub struct Console {
    pub id: u64,
    pub node: NodeId,
    pub name: String,
    pub lines: VecDeque<String>,
    pub input: String,
    pub history: Vec<String>,
    pub hist_pos: Option<usize>,
    pub job: Option<JobId>,
    pub focus_input: bool,
    /// Konsolen är kopplad till en körande VM: det man skriver skickas till dess stdin.
    pub attached: bool,
}

impl Console {
    pub fn print(&mut self, text: impl Into<String>) {
        self.lines.push_back(text.into());
        while self.lines.len() > MAX_LINES {
            self.lines.pop_front();
        }
    }
}

/// Vart fångsten visas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CapKind {
    /// Text i fliken Fångst.
    #[default]
    Text,
    /// Skickas till Wireshark.
    Wireshark,
    /// Skrivs till en PCAP-fil (och visas som text).
    Pcap,
}

/// En trafikfångst på ett gränssnitt.
pub struct Capture {
    pub kind: CapKind,
    /// "Fångar på pc1 eth0 (mot br1)".
    pub label: String,
    /// Kabeln och änden fångsten hör till (för "Öppna i Wireshark").
    pub point: Option<(LinkId, Option<NodeId>)>,
    /// FIFO som Wireshark läser från.
    pub fifo: Option<std::path::PathBuf>,
    pub id: u64,
    pub title: String,
    pub ns: Option<String>,
    pub ifname: String,
    pub filter: String,
    pub show_mac: bool,
    pub job: Option<JobId>,
    pub lines: VecDeque<String>,
}

impl Capture {
    pub fn print(&mut self, text: impl Into<String>) {
        self.lines.push_back(text.into());
        while self.lines.len() > MAX_LINES {
            self.lines.pop_front();
        }
    }

    /// `[ip netns exec NS] tcpdump -l -nn [-e] -i IF [filter]`.
    pub fn argv(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        if let Some(ns) = &self.ns {
            v.extend(["ip", "netns", "exec", ns.as_str()].map(String::from));
        }
        v.extend(["tcpdump", "-l", "-nn"].map(String::from));
        if self.show_mac {
            v.push("-e".into());
        }
        v.push("-i".into());
        v.push(self.ifname.clone());
        match shell_words::split(&self.filter) {
            Ok(words) => v.extend(words),
            Err(_) => v.extend(self.filter.split_whitespace().map(String::from)),
        }
        v
    }
}

#[derive(Default)]
pub struct BottomState {
    pub tab: Tab,
    pub consoles: Vec<Console>,
    pub active_console: Option<u64>,
    pub log: Vec<LogEntry>,
    pub captures: Vec<Capture>,
    pub active_capture: Option<u64>,
    /// Var Konsol-fliken ritades senast (för guidens markering).
    pub console_tab_rect: Option<egui::Rect>,
    /// Skriptet som körs eller kördes senast.
    pub script_name: String,
    pub script_lines: VecDeque<String>,
    pub script_running: bool,
    /// `Some(kod)` när skriptet är klart.
    pub script_exit: Option<Option<i32>>,
    next_id: u64,
}

impl BottomState {
    pub fn alloc(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Öppnar (eller väljer) konsolen för en enhet och returnerar dess id.
    pub fn open_console(&mut self, topo: &Topology, node: NodeId) -> Option<u64> {
        let n = topo.node(node)?;
        let id = if let Some(c) = self.consoles.iter_mut().find(|c| c.node == node) {
            c.name = n.name.clone();
            c.focus_input = true;
            c.id
        } else {
            let id = self.alloc();
            self.consoles.push(Console {
                id,
                node,
                name: n.name.clone(),
                lines: VecDeque::new(),
                input: String::new(),
                history: Vec::new(),
                hist_pos: None,
                job: None,
                focus_input: true,
                attached: false,
            });
            id
        };
        self.active_console = Some(id);
        self.tab = Tab::Console;
        Some(id)
    }

    pub fn console_mut(&mut self, id: u64) -> Option<&mut Console> {
        self.consoles.iter_mut().find(|c| c.id == id)
    }

    pub fn capture_mut(&mut self, id: u64) -> Option<&mut Capture> {
        self.captures.iter_mut().find(|c| c.id == id)
    }

    pub fn push_log(&mut self, line: String, status: LogStatus) -> u64 {
        let key = self.alloc();
        self.log.push(LogEntry {
            key,
            line,
            output: String::new(),
            status,
        });
        if self.log.len() > MAX_LOG {
            let extra = self.log.len() - MAX_LOG;
            self.log.drain(..extra);
        }
        key
    }

    pub fn log_mut(&mut self, key: u64) -> Option<&mut LogEntry> {
        self.log.iter_mut().rev().find(|e| e.key == key)
    }
}

/// Det bottenpanelen behöver veta utifrån.
pub struct BottomCtx<'a> {
    pub topo: &'a Topology,
    pub problems: &'a [Problem],
}

/// Saker bottenpanelen ber appen göra.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BottomAction {
    /// Kör en rad i en konsol (appen bygger kommandot).
    RunConsole {
        console: u64,
        input: String,
    },
    CancelConsole(u64),
    /// Text till stdin på VM:en som konsolen är kopplad till.
    SendInput {
        console: u64,
        text: String,
    },
    CloseConsole(u64),
    /// Starta (om) fångsten med nuvarande filter.
    StartCapture(u64),
    /// Öppna fångstpunkten i Wireshark.
    OpenWireshark(u64),
    StopCapture(u64),
    CloseCapture(u64),
    CancelScript,
    /// Läs in nätet som skriptet byggde i ritytan.
    LoadFromComputer,
    Select(Selection),
}

pub fn show(ui: &mut egui::Ui, st: &mut BottomState, cx: &BottomCtx<'_>) -> Vec<BottomAction> {
    let mut actions = Vec::new();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = if ui.available_width() < 360.0 { 2.0 } else { 8.0 };
        let r = ui.selectable_value(&mut st.tab, Tab::Console, tr("Konsol"));
        st.console_tab_rect = Some(r.rect);
        ui.selectable_value(&mut st.tab, Tab::Log, tr("Logg"));
        ui.selectable_value(&mut st.tab, Tab::Capture, tr("Fångst"));
        ui.selectable_value(
            &mut st.tab,
            Tab::Script,
            if st.script_running {
                tr("Skript *")
            } else {
                tr("Skript")
            },
        );
        ui.selectable_value(
            &mut st.tab,
            Tab::Problems,
            trf(format!("Problem ({})", cx.problems.len())),
        );
    });
    ui.separator();
    match st.tab {
        Tab::Console => console_tab(ui, st, cx, &mut actions),
        Tab::Log => log_tab(ui, st),
        Tab::Capture => capture_tab(ui, st, &mut actions),
        Tab::Script => script_tab(ui, st, &mut actions),
        Tab::Problems => problems_tab(ui, cx, &mut actions),
    }
    actions
}

fn quick_commands(topo: &Topology, node: NodeId) -> Vec<String> {
    let Some(n) = topo.node(node) else {
        return Vec::new();
    };
    match n.kind {
        NodeKind::Switch => vec![
            "bridge fdb show".into(),
            "bridge link".into(),
            "ip -br link".into(),
        ],
        NodeKind::OvsSwitch => vec![
            "ovs-vsctl show".into(),
            format!("ovs-appctl fdb/show {}", n.name),
            "ip -br link".into(),
        ],
        NodeKind::Host => vec![
            "ip -br addr".into(),
            "ip -br link".into(),
            "ip route".into(),
            "bridge fdb show".into(),
        ],
        NodeKind::External => vec!["ip -br addr".into(), "ip -br link".into()],
        _ => vec!["ip -br addr".into(), "ip -br link".into(), "ip route".into()],
    }
}

fn console_tab(ui: &mut egui::Ui, st: &mut BottomState, cx: &BottomCtx<'_>, actions: &mut Vec<BottomAction>) {
    if st.consoles.is_empty() {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(">_")
                    .monospace()
                    .size(16.0)
                    .color(ui.visuals().hyperlink_color),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(tr("Dubbelklicka på en enhet för att öppna en konsol.")).weak(),
                )
                .wrap(),
            );
        });
        return;
    }
    if st
        .active_console
        .is_none_or(|a| !st.consoles.iter().any(|c| c.id == a))
    {
        st.active_console = st.consoles.first().map(|c| c.id);
    }
    // Delflikar.
    let mut close = None;
    ui.horizontal_wrapped(|ui| {
        for c in &st.consoles {
            let sel = st.active_console == Some(c.id);
            if ui.selectable_label(sel, &c.name).clicked() {
                st.active_console = Some(c.id);
            }
            if ui.small_button("×").on_hover_text(tr("Stäng konsolen")).clicked() {
                close = Some(c.id);
            }
            ui.add_space(6.0);
        }
    });
    if let Some(id) = close {
        actions.push(BottomAction::CloseConsole(id));
        return;
    }
    let Some(active) = st.active_console else { return };
    let Some(c) = st.consoles.iter_mut().find(|c| c.id == active) else {
        return;
    };
    let quick = quick_commands(cx.topo, c.node);

    let attached = c.attached;
    ui.horizontal_wrapped(|ui| {
        for q in quick.iter().filter(|_| !attached) {
            if ui.small_button(RichText::new(q).monospace()).clicked() {
                if c.job.is_some() {
                    c.print(tr("Ett kommando körs redan. Tryck på Avbryt först."));
                } else {
                    c.print(format!("{}# {q}", c.name));
                    actions.push(BottomAction::RunConsole {
                        console: c.id,
                        input: q.clone(),
                    });
                }
                c.focus_input = true;
            }
        }
        ui.add_enabled_ui(c.job.is_some(), |ui| {
            if ui
                .button(tr("Avbryt"))
                .on_hover_text(tr("Avbryt kommandot (Ctrl+C)"))
                .clicked()
            {
                if c.attached {
                    actions.push(BottomAction::SendInput {
                        console: c.id,
                        text: "\x03".into(),
                    });
                } else {
                    actions.push(BottomAction::CancelConsole(c.id));
                }
            }
        });
        if ui.button(tr("Rensa")).clicked() {
            c.lines.clear();
        }
    });

    let row_h = ui.text_style_height(&TextStyle::Monospace);
    let input_h = ui.spacing().interact_size.y + 8.0;
    let avail = (ui.available_height() - input_h).max(row_h * 2.0);
    egui::ScrollArea::both()
        .id_salt(("console_scroll", c.id))
        .auto_shrink([false, false])
        .max_height(avail)
        .stick_to_bottom(true)
        .show_rows(ui, row_h, c.lines.len(), |ui, range| {
            for i in range {
                if let Some(l) = c.lines.get(i) {
                    ui.add(
                        egui::Label::new(RichText::new(l).monospace()).wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
            }
        });

    // Inmatning.
    let input_id = egui::Id::unique(("console_input", c.id));
    let focused = ui.memory(|m| m.has_focus(input_id));
    if focused {
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) && !c.history.is_empty() {
            let pos = match c.hist_pos {
                None => c.history.len() - 1,
                Some(p) => p.saturating_sub(1),
            };
            c.hist_pos = Some(pos);
            c.input = c.history[pos].clone();
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
            match c.hist_pos {
                Some(p) if p + 1 < c.history.len() => {
                    c.hist_pos = Some(p + 1);
                    c.input = c.history[p + 1].clone();
                }
                Some(_) => {
                    c.hist_pos = None;
                    c.input.clear();
                }
                None => {}
            }
        }
        if c.job.is_some() && ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::C)) {
            if c.attached {
                actions.push(BottomAction::SendInput {
                    console: c.id,
                    text: "\x03".into(),
                });
            } else {
                actions.push(BottomAction::CancelConsole(c.id));
            }
        }
    }
    let mut submit = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{}#", c.name)).monospace().strong());
        let resp = ui.add(
            egui::TextEdit::singleline(&mut c.input)
                .id(input_id)
                .font(TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .hint_text(tr("skriv ett kommando, t.ex. ping 10.0.0.2 -c 3")),
        );
        if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submit = true;
        }
        if c.focus_input {
            resp.request_focus();
            c.focus_input = false;
        }
    });
    if submit {
        let line = c.input.trim().to_string();
        c.input.clear();
        c.hist_pos = None;
        c.focus_input = true;
        if c.attached {
            // En körande VM: texten går rakt till dess serieport (ekot kommer därifrån).
            actions.push(BottomAction::SendInput {
                console: c.id,
                text: format!("{line}\n"),
            });
        } else if !line.is_empty() {
            if c.history.last() != Some(&line) {
                c.history.push(line.clone());
                if c.history.len() > 200 {
                    c.history.remove(0);
                }
            }
            c.print(format!("{}# {line}", c.name));
            if line == "clear" || line == "rensa" {
                c.lines.clear();
            } else if c.job.is_some() {
                c.print(tr("Ett kommando körs redan. Tryck på Avbryt först."));
            } else {
                actions.push(BottomAction::RunConsole {
                    console: c.id,
                    input: line,
                });
            }
        }
    }
}

fn log_tab(ui: &mut egui::Ui, st: &mut BottomState) {
    ui.horizontal(|ui| {
        if ui.button(tr("Rensa")).clicked() {
            st.log.clear();
        }
        if ui.button(tr("Kopiera allt")).clicked() {
            let mut s = String::new();
            for e in &st.log {
                let mark = match e.status {
                    LogStatus::Running => "..",
                    LogStatus::Ok => tr("OK"),
                    LogStatus::Failed => tr("FEL"),
                    LogStatus::Ignored => tr("(ignorerat)"),
                    LogStatus::Info => "-",
                };
                s.push_str(&format!("{mark} {}\n", trl(&e.line)));
                if !e.output.trim().is_empty() {
                    for l in e.output.lines() {
                        s.push_str(&format!("    {}\n", trl(l)));
                    }
                }
            }
            ui.ctx().copy_text(s);
        }
        ui.weak(trf(format!("{} poster", st.log.len())));
    });
    if st.log.is_empty() {
        ui.weak(tr(
            "Loggen är tom. Här visas kommandona när nätet byggs eller rivs.",
        ));
        return;
    }
    let dark = ui.visuals().dark_mode;
    let green = if dark {
        Color32::from_rgb(110, 210, 120)
    } else {
        Color32::from_rgb(20, 130, 40)
    };
    let red = if dark {
        Color32::from_rgb(240, 100, 100)
    } else {
        Color32::from_rgb(190, 30, 30)
    };
    egui::ScrollArea::both()
        .id_salt("log_scroll")
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show(ui, |ui| {
            for e in &st.log {
                let (mark, color) = match e.status {
                    LogStatus::Running => ("..", ui.visuals().text_color()),
                    LogStatus::Ok => (tr("OK"), green),
                    LogStatus::Failed => (tr("FEL"), red),
                    LogStatus::Ignored => (tr("(ignorerat)"), ui.visuals().weak_text_color()),
                    LogStatus::Info => ("-", ui.visuals().text_color()),
                };
                let text = RichText::new(format!("{mark} {}", trl(&e.line)))
                    .monospace()
                    .color(color);
                if e.output.trim().is_empty() {
                    ui.add(egui::Label::new(text).wrap_mode(egui::TextWrapMode::Extend));
                } else {
                    egui::CollapsingHeader::new(text)
                        .id_salt(("log_entry", e.key))
                        .default_open(e.status == LogStatus::Failed)
                        .show(ui, |ui| {
                            for l in e.output.lines() {
                                ui.add(
                                    egui::Label::new(RichText::new(trl(l)).monospace().weak())
                                        .wrap_mode(egui::TextWrapMode::Extend),
                                );
                            }
                        });
                }
            }
        });
}

fn capture_color(dark: bool, line: &str) -> Option<Color32> {
    let l = line.to_ascii_uppercase();
    if l.contains("4789") || l.contains("VXLAN") {
        Some(if dark {
            Color32::from_rgb(200, 150, 240)
        } else {
            Color32::from_rgb(120, 50, 170)
        })
    } else if l.contains("ICMP") {
        Some(if dark {
            Color32::from_rgb(230, 210, 110)
        } else {
            Color32::from_rgb(140, 110, 0)
        })
    } else if l.contains("ARP") {
        Some(if dark {
            Color32::from_rgb(120, 170, 240)
        } else {
            Color32::from_rgb(30, 80, 170)
        })
    } else {
        None
    }
}

fn capture_tab(ui: &mut egui::Ui, st: &mut BottomState, actions: &mut Vec<BottomAction>) {
    if st.captures.is_empty() {
        ui.weak(tr(
            "Ingen fångst pågår. Högerklicka på en kabel och välj Fånga trafik.",
        ));
        return;
    }
    if st
        .active_capture
        .is_none_or(|a| !st.captures.iter().any(|c| c.id == a))
    {
        st.active_capture = st.captures.first().map(|c| c.id);
    }
    let mut close = None;
    ui.horizontal_wrapped(|ui| {
        for c in &st.captures {
            let sel = st.active_capture == Some(c.id);
            let label = if c.job.is_some() {
                format!("* {}", c.title)
            } else {
                c.title.clone()
            };
            if ui.selectable_label(sel, label).clicked() {
                st.active_capture = Some(c.id);
            }
            if ui.small_button("×").on_hover_text(tr("Stäng fångsten")).clicked() {
                close = Some(c.id);
            }
            ui.add_space(6.0);
        }
    });
    if let Some(id) = close {
        actions.push(BottomAction::CloseCapture(id));
        return;
    }
    let Some(active) = st.active_capture else { return };
    let Some(c) = st.captures.iter_mut().find(|c| c.id == active) else {
        return;
    };
    if !c.label.is_empty() {
        ui.label(RichText::new(trf(format!("Fångar på {}", c.label))).strong());
    }
    let filter_err = capture::check_capture_filter(&c.filter).err();
    let text_kind = c.kind == CapKind::Text;
    ui.horizontal(|ui| {
        ui.label(tr("Filter:"));
        let resp = ui.add(
            egui::TextEdit::singleline(&mut c.filter)
                .desired_width(260.0)
                .hint_text(tr("t.ex. icmp, arp eller udp port 4789")),
        );
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) && filter_err.is_none();
        if text_kind {
            ui.checkbox(&mut c.show_mac, tr("-e (visa MAC)"));
        }
        if !text_kind {
            if c.job.is_some() && ui.button(tr("Stoppa")).clicked() {
                actions.push(BottomAction::StopCapture(c.id));
            }
        } else if c.job.is_some() {
            if ui.button(tr("Stopp")).clicked() {
                actions.push(BottomAction::StopCapture(c.id));
            }
            if ui
                .add_enabled(filter_err.is_none(), egui::Button::new(tr("Starta om")))
                .on_hover_text(tr("Startar om med filtret och inställningarna"))
                .clicked()
                || enter
            {
                actions.push(BottomAction::StartCapture(c.id));
            }
        } else if ui
            .add_enabled(filter_err.is_none(), egui::Button::new(tr("Start")))
            .clicked()
            || enter
        {
            actions.push(BottomAction::StartCapture(c.id));
        }
        if c.point.is_some()
            && ui
                .button(tr("Öppna i Wireshark"))
                .on_hover_text(tr("Öppnar den här fångstpunkten i Wireshark"))
                .clicked()
        {
            actions.push(BottomAction::OpenWireshark(c.id));
        }
        if ui.button(tr("Rensa")).clicked() {
            c.lines.clear();
        }
    });
    if let Some(e) = &filter_err {
        ui.colored_label(
            Color32::from_rgb(240, 100, 100),
            trf(format!("Filtret är ogiltigt: {e}")),
        );
    }
    ui.horizontal(|ui| {
        ui.weak(tr("Exempel:"));
        for ex in ["icmp", "arp", "port 67 or port 68", "vlan"] {
            if ui
                .small_button(ex)
                .on_hover_text(tr("Fyller i filtret"))
                .clicked()
            {
                c.filter = ex.to_string();
            }
        }
    });
    let dark = ui.visuals().dark_mode;
    let row_h = ui.text_style_height(&TextStyle::Monospace);
    egui::ScrollArea::both()
        .id_salt(("capture_scroll", c.id))
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show_rows(ui, row_h, c.lines.len(), |ui, range| {
            for i in range {
                if let Some(l) = c.lines.get(i) {
                    let mut t = RichText::new(l).monospace();
                    if let Some(col) = capture_color(dark, l) {
                        t = t.color(col);
                    }
                    ui.add(egui::Label::new(t).wrap_mode(egui::TextWrapMode::Extend));
                }
            }
        });
}

fn problems_tab(ui: &mut egui::Ui, cx: &BottomCtx<'_>, actions: &mut Vec<BottomAction>) {
    if cx.problems.is_empty() {
        ui.label(tr("Inga problem hittades."));
        return;
    }
    let dark = ui.visuals().dark_mode;
    let red = if dark {
        Color32::from_rgb(240, 100, 100)
    } else {
        Color32::from_rgb(190, 30, 30)
    };
    let yellow = if dark {
        Color32::from_rgb(235, 200, 90)
    } else {
        Color32::from_rgb(160, 110, 0)
    };
    egui::ScrollArea::vertical()
        .id_salt("problems_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for p in cx.problems {
                let (icon, color) = match p.severity {
                    Severity::Error => (tr("Fel"), red),
                    Severity::Warning => (tr("Varning"), yellow),
                };
                let clickable = p.node.is_some() || p.link.is_some();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).color(color));
                    let resp = ui.selectable_label(false, trl(&p.message));
                    let show = clickable
                        && ui
                            .small_button(tr("Visa"))
                            .on_hover_text(tr("Markera i ritytan"))
                            .clicked();
                    if show
                        || (clickable
                            && resp
                                .on_hover_text(tr("Klicka för att markera i ritytan"))
                                .clicked())
                    {
                        if let Some(l) = p.link {
                            actions.push(BottomAction::Select(Selection::Link(l)));
                        } else if let Some(n) = p.node {
                            actions.push(BottomAction::Select(Selection::Node(n)));
                        }
                    }
                });
            }
        });
}

fn script_tab(ui: &mut egui::Ui, st: &mut BottomState, actions: &mut Vec<BottomAction>) {
    if st.script_name.is_empty() {
        ui.weak(tr(
            "Inget skript har körts. Välj Nät, Kör skript… för att köra ett eget bygg.sh som root.",
        ));
        return;
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new(&st.script_name).monospace().strong());
        match st.script_exit {
            None if st.script_running => {
                ui.spinner();
                ui.label(tr("körs…"));
            }
            None => {}
            Some(Some(0)) => {
                ui.label(tr("klart (kod 0)"));
            }
            Some(Some(c)) => {
                ui.label(trf(format!("avslutades med kod {c}")));
            }
            Some(None) => {
                ui.label(tr("avbrutet"));
            }
        }
        ui.add_enabled_ui(st.script_running, |ui| {
            if ui.button(tr("Avbryt")).clicked() {
                actions.push(BottomAction::CancelScript);
            }
        });
        if ui.button(tr("Rensa")).clicked() {
            st.script_lines.clear();
        }
        if st.script_exit == Some(Some(0)) && ui.button(tr("Läs in nätet i ritytan")).clicked() {
            actions.push(BottomAction::LoadFromComputer);
        }
    });
    let row_h = ui.text_style_height(&TextStyle::Monospace);
    egui::ScrollArea::both()
        .id_salt("script_scroll")
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show_rows(ui, row_h, st.script_lines.len(), |ui, range| {
            for i in range {
                if let Some(l) = st.script_lines.get(i) {
                    ui.add(
                        egui::Label::new(RichText::new(l).monospace()).wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
            }
        });
}
