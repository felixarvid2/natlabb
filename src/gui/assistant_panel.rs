//! Panelen "AI-assistenten": samtalet, frågorna och inställningarna.
//!
//! Panelen gör ingenting själv. `show` ritar och returnerar `PanelAction`; appen
//! (`app/assistant.rs`) sköter motorn, verktygen, filerna och nätet. Besluten om
//! vad AI:n får göra (`gate`) och det som går att prova utan fönster ligger här.

use crate::i18n::{tr, trf, trl};
use eframe::egui::text::LayoutJob;
use eframe::egui::{self, FontId, RichText, TextFormat, Ui};
use serde::{Deserialize, Serialize};

use crate::assistant::keys::{Keys, Source};
use crate::assistant::providers::{self, Provider};
use crate::assistant::settings::{EngineKind, Settings};
use crate::assistant::{Choice, Conversation, Entry, Question, QuestionKind, Status, ToolState};
use crate::control::Request;
use crate::model::Topology;

use super::design;

/// Vad assistenten får göra med ritningen.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EditMode {
    /// Ändringar görs direkt, som ett ångra-steg.
    #[default]
    Direct,
    /// Ändringarna visas först.
    Ask,
    /// Ändringar nekas.
    Read,
}

impl EditMode {
    pub const ALL: [EditMode; 3] = [EditMode::Direct, EditMode::Ask, EditMode::Read];

    pub fn label(self) -> &'static str {
        match self {
            EditMode::Direct => tr("Rita direkt"),
            EditMode::Ask => tr("Fråga först"),
            EditMode::Read => tr("Bara läsa"),
        }
    }

    fn hint(self) -> &'static str {
        match self {
            EditMode::Direct => {
                tr("Ändringar i ritningen görs direkt och kan ångras. Bygga och riva frågar alltid.")
            }
            EditMode::Ask => tr("Du får se ändringarna och säga ja innan de görs."),
            EditMode::Read => tr("Assistenten får läsa och förklara, men inte ändra något."),
        }
    }
}

/// Vad appen ska göra med en förfrågan från assistenten.
#[derive(Debug, Clone, PartialEq)]
pub enum Gate {
    /// Läsning: utförs.
    Pass,
    Refuse(String),
    /// Ändringar i ritningen: görs genast.
    Apply,
    /// Ändringar i ritningen: fråga först.
    AskEdits,
    /// Fråga användaren innan förfrågan utförs.
    Confirm {
        kind: QuestionKind,
        title: String,
    },
}

/// Besluten på ett ställe. `no_ask` är "Fråga inte mer i det här samtalet"
/// och gäller bara bygge.
pub fn gate(request: &Request, mode: EditMode, exam: bool, no_ask: bool) -> Gate {
    if exam {
        return Gate::Refuse(tr("Assistenten är avstängd för det här uppdraget.").into());
    }
    let confirm = |title: String| Gate::Confirm {
        kind: QuestionKind::Action,
        title,
    };
    let gate = match request {
        Request::GetNetwork
        | Request::Check
        | Request::AddressPlan { .. }
        | Request::WhatIf { .. }
        | Request::Grade
        | Request::Routes { .. }
        | Request::MacTable { .. }
        | Request::Neighbors { .. }
        | Request::Trace { .. }
        | Request::Troubleshoot { .. }
        | Request::Diagnose { .. }
        | Request::AzureStatus
        | Request::AzureListVms { .. }
        | Request::AwsStatus { .. }
        | Request::AwsListInstances { .. }
        | Request::ListContainers { .. }
        | Request::Kubernetes { .. }
        | Request::Sdwan
        | Request::Test { .. }
        // Sparar en fil bredvid labbet; nätet och ritningen rörs inte.
        | Request::Export { .. }
        | Request::SnapshotSave { .. }
        | Request::SnapshotList
        | Request::ListMachines
        // Inspelningen är en fil bredvid labbet; nätet rörs inte.
        | Request::RecordingList
        | Request::RecordingShow { .. }
        | Request::RecordingStart
        | Request::RecordingStop
        | Request::SnapshotDiff { .. }
        | Request::TrafficStatus
        | Request::Flows { .. }
        | Request::Calls
        | Request::ZeroTrust {}
        | Request::Waf {}
        | Request::DnsAttempts {}
        | Request::WafProbe { .. }
        | Request::ZeroTrustProbe { .. }
            | Request::Siem { .. }
        | Request::Metrics { .. }
        | Request::Netbox { .. }
        | Request::Iot
        | Request::Modbus
        | Request::TrafficStop => return Gate::Pass,
        Request::Edit { .. } | Request::ProposeEdits { .. } => match mode {
            EditMode::Direct => Gate::Apply,
            // Bara läsa nekas nedan.
            EditMode::Ask | EditMode::Read => Gate::AskEdits,
        },
        Request::Build => {
            if no_ask {
                Gate::Pass
            } else {
                Gate::Confirm {
                    kind: QuestionKind::Build,
                    title: tr("Bygga nätet?").into(),
                }
            }
        }
        Request::Teardown => confirm(tr("Riva det byggda nätet?").into()),
        Request::ImportConfig { .. } => {
            confirm(tr("Ersätta ritningen med en import av konfiguration?").into())
        }
        Request::SnapshotRestore { name } => {
            confirm(trf(format!("Återställa ritningen till ögonblicksbilden \"{name}\"?")))
        }
        Request::TrafficStart { .. } if !no_ask => {
            confirm(tr("Starta trafikgeneratorn i det byggda nätet?").into())
        }
        Request::TrafficStart { .. } => return Gate::Pass,
        Request::CallStart { from, to, .. } if !no_ask => {
            confirm(trf(format!("Ringa från {from} till {to}?")))
        }
        Request::CallStart { .. } => return Gate::Pass,
        Request::IotCommand { device, command } if !no_ask => {
            confirm(trf(format!("Skicka {command} till {device}?")))
        }
        Request::IotCommand { .. } => return Gate::Pass,
        Request::ModbusWrite {
            plc, register, value, ..
        } if !no_ask => confirm(trf(format!("Skriva {register} = {value} i {plc}?"))),
        Request::ModbusWrite { .. } => return Gate::Pass,
        // Testet fyller labbets kablar med trafik.
        Request::Speedtest { from, to, .. } if !no_ask => {
            confirm(trf(format!("Mäta hastigheten från {from} till {to}?")))
        }
        Request::Speedtest { .. } => return Gate::Pass,
        Request::Multicast { from, to, .. } if !no_ask => {
            confirm(trf(format!("Sända multicast från {from} till {}?", to.join(", "))))
        }
        Request::Multicast { .. } => return Gate::Pass,
        Request::FaultTest { fel, .. } => confirm(trf(format!(
            "Göra ett feltest ({}) i det byggda nätet?",
            fel.join(", ")
        ))),
        Request::StartVm { device } => confirm(trf(format!("Starta VM:en {device}?"))),
        Request::ResetPort { device, iface } => confirm(trf(format!("Återställa porten {iface} i {device}?"))),
        Request::AzureConnect { device } => confirm(trf(format!(
            "Koppla in {device} i Azure? Det ändrar i Azure och bygger nätet."
        ))),
        Request::AzureDisconnect { device } => confirm(trf(format!("Ta bort tunneln för {device} i Azure?"))),
        Request::AzureStartVm { device } => confirm(trf(format!("Starta VM:en bakom {device} i Azure?"))),
        Request::AzureStopVm { device } => confirm(trf(format!("Stänga av VM:en bakom {device} i Azure?"))),
        Request::AwsConnect { device } => confirm(trf(format!(
            "Koppla in {device} i AWS? Det öppnar en UDP-port från alla adresser i säkerhetsgruppen, installerar tunneln i instansen och bygger nätet."
        ))),
        Request::AwsDisconnect { device } => confirm(trf(format!("Ta bort tunneln och porten för {device} i AWS?"))),
        Request::AwsStartInstance { device } => confirm(trf(format!(
            "Starta instansen bakom {device} i AWS? Startade instanser kostar pengar."
        ))),
        Request::AwsStopInstance { device } => confirm(trf(format!("Stänga av instansen bakom {device} i AWS?"))),
    };
    if mode == EditMode::Read {
        return Gate::Refuse(
            tr("Läget är Bara läsa: användaren tillåter inga ändringar. Förklara vad du hade gjort.").into(),
        );
    }
    gate
}

/// En rad om läget som följer med varje fråga.
pub fn context_line(
    topo: &Topology,
    built: bool,
    direct: bool,
    mode: EditMode,
    selected: &[String],
) -> String {
    let mut s = trf(format!(
        "[Ritningen: {} enheter, {} kablar; {}; {}; {}",
        topo.nodes.len(),
        topo.links.len(),
        if built { tr("byggt") } else { tr("inte byggt") },
        if direct {
            tr("Bygg direkt")
        } else {
            tr("Bygg med knappen")
        },
        mode.label(),
    ));
    if !selected.is_empty() {
        s.push_str(&trf(format!("; markerat: {}", selected.join(", "))));
    }
    s.push(']');
    s
}

/// Fyra förslag som passar ritningen.
pub fn suggestions(topo: &Topology) -> [&'static str; 4] {
    if topo.nodes.is_empty() {
        [
            tr("Rita ett litet kontor med router, switch och tre datorer"),
            tr("Rita två nät med en router mellan dem"),
            tr("Rita ett nät med två VLAN på en switch"),
            tr("Vad kan du hjälpa till med?"),
        ]
    } else {
        [
            tr("Förklara nätet"),
            tr("Leta efter fel"),
            tr("Bygg och kontrollera att alla når varandra"),
            tr("Föreslå förbättringar av nätet"),
        ]
    }
}

/// Svaret på en fråga som en nyare fråga har ersatt. Den visas inte.
pub const REPLACED: &str = "Ersatt av frågan nedan";

#[derive(Debug, Clone, PartialEq)]
pub enum Span {
    Plain(String),
    Bold(String),
    Code(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    Heading(usize, Vec<Span>),
    /// Indrag, märke (punkt eller nummer) och text.
    Item(usize, String, Vec<Span>),
    Code(String),
    /// Rader med celler; den första är rubrikraden.
    Table(Vec<Vec<Vec<Span>>>),
    Text(Vec<Span>),
    Rule,
    Gap,
}

/// Cellerna i en tabellrad (`| a | b |`).
fn cells(line: &str) -> Option<Vec<&str>> {
    let inner = line.trim().strip_prefix('|')?;
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    Some(inner.split('|').map(str::trim).collect())
}

/// Tecken som programmets typsnitt saknar blir ord eller tecken som finns, i
/// stället för tomma rutor. Språkmodeller skriver gärna pilar och emoji.
fn readable(text: &str, mut known: impl FnMut(char) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() || known(c) {
            out.push(c);
            continue;
        }
        out.push_str(match c {
            '\u{2192}' | '\u{21d2}' | '\u{27f6}' | '\u{279c}' => "->",
            '\u{2190}' | '\u{21d0}' => "<-",
            '\u{2194}' | '\u{21d4}' | '\u{27f7}' => "<->",
            '\u{2713}' | '\u{2714}' | '\u{2705}' => tr("OK"),
            '\u{2717}' | '\u{2718}' | '\u{274c}' => tr("Nej"),
            '\u{2010}'..='\u{2015}' | '\u{2212}' => "-",
            '\u{2248}' => "ca",
            '\u{2264}' => "<=",
            '\u{2265}' => ">=",
            '\u{a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' => " ",
            _ => "",
        });
    }
    out
}

fn spans(line: &str) -> Vec<Span> {
    let mut out = Vec::new();
    let mut plain = String::new();
    let mut rest = line;
    let flush = |plain: &mut String, out: &mut Vec<Span>| {
        if !plain.is_empty() {
            out.push(Span::Plain(std::mem::take(plain)));
        }
    };
    while let Some(c) = rest.chars().next() {
        let marked = ["**", "`"].into_iter().find_map(|m| {
            let inner = rest.strip_prefix(m)?;
            let end = inner.find(m)?;
            (end > 0).then(|| (m, &inner[..end], &inner[end + m.len()..]))
        });
        match marked {
            Some((m, text, after)) => {
                flush(&mut plain, &mut out);
                out.push(if m == "`" {
                    Span::Code(text.into())
                } else {
                    Span::Bold(text.into())
                });
                rest = after;
            }
            None => {
                plain.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    flush(&mut plain, &mut out);
    out
}

/// Den enkla markdown som svaren använder: rubriker, listor, kod och fetstil.
/// Ett kodblock som inte är slut än (svaret strömmar) visas som kod.
pub fn markdown(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut code: Option<Vec<&str>> = None;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            match code.take() {
                Some(lines) => out.push(Block::Code(lines.join("\n"))),
                None => code = Some(Vec::new()),
            }
            continue;
        }
        if let Some(lines) = &mut code {
            lines.push(line);
            continue;
        }
        let trimmed = line.trim_start();
        let indent = (line.len() - trimmed.len()) / 2;
        let hashes = trimmed.len() - trimmed.trim_start_matches('#').len();
        let bullet = ["- ", "* ", "+ "].iter().find_map(|p| trimmed.strip_prefix(p));
        let digits = trimmed.len() - trimmed.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let number = (digits > 0)
            .then(|| trimmed[digits..].strip_prefix(". "))
            .flatten();
        if let Some(c) = cells(trimmed) {
            // Strecket under rubrikraden (|---|:--:|) är ingen rad.
            let ruler = c
                .iter()
                .all(|c| !c.is_empty() && c.chars().all(|c| "-: ".contains(c)));
            let row = || c.iter().map(|c| spans(c)).collect();
            match out.last_mut() {
                Some(Block::Table(_)) if ruler => {}
                Some(Block::Table(rows)) => rows.push(row()),
                _ => out.push(Block::Table(vec![row()])),
            }
        } else if trimmed.len() >= 3
            && ["-", "*", "_"]
                .iter()
                .any(|m| trimmed.replace(m, "").trim().is_empty())
        {
            out.push(Block::Rule);
        } else if trimmed.is_empty() {
            if !matches!(out.last(), None | Some(Block::Gap)) {
                out.push(Block::Gap);
            }
        } else if hashes > 0 && trimmed[hashes..].starts_with(' ') {
            out.push(Block::Heading(hashes, spans(trimmed[hashes..].trim())));
        } else if let Some(t) = bullet {
            out.push(Block::Item(indent, "\u{2022}".into(), spans(t)));
        } else if let Some(t) = number {
            out.push(Block::Item(indent, format!("{}.", &trimmed[..digits]), spans(t)));
        } else {
            out.push(Block::Text(spans(trimmed)));
        }
    }
    if let Some(lines) = code {
        out.push(Block::Code(lines.join("\n")));
    }
    out
}

fn line(ui: &mut Ui, spans: &[Span], size: f32, strong: bool) {
    let v = ui.visuals();
    let (normal, bold, code_bg) = (v.text_color(), v.strong_text_color(), v.code_bg_color);
    let mut job = LayoutJob::default();
    job.wrap.max_width = ui.available_width();
    for s in spans {
        let (text, font, color, background) = match s {
            Span::Plain(t) if !strong => (t, FontId::proportional(size), normal, Default::default()),
            Span::Plain(t) | Span::Bold(t) => (t, FontId::proportional(size), bold, Default::default()),
            Span::Code(t) => (t, FontId::monospace(size - 1.0), bold, code_bg),
        };
        let text = ui.fonts_mut(|f| readable(text, |c| f.has_glyph(&font, c)));
        job.append(
            &text,
            0.0,
            TextFormat {
                font_id: font,
                color,
                background,
                ..Default::default()
            },
        );
    }
    ui.add(egui::Label::new(job).wrap());
}

fn answer_text(ui: &mut Ui, text: &str) {
    for (i, block) in markdown(text).into_iter().enumerate() {
        ui.push_id(i, |ui| match block {
            Block::Heading(level, s) => line(ui, &s, if level < 3 { 16.0 } else { 14.5 }, true),
            Block::Item(indent, mark, s) => {
                ui.horizontal_top(|ui| {
                    ui.add_space(6.0 + 14.0 * indent as f32);
                    ui.label(mark);
                    ui.vertical(|ui| line(ui, &s, 13.5, false));
                });
            }
            Block::Code(code) => {
                egui::Frame::new()
                    .fill(ui.visuals().code_bg_color)
                    .corner_radius(4)
                    .inner_margin(6)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(code).monospace()).wrap());
                    });
            }
            Block::Table(rows) => {
                egui::ScrollArea::horizontal().show(ui, |ui| {
                    egui::Grid::new("table")
                        .striped(true)
                        .spacing([14.0, 4.0])
                        .show(ui, |ui| {
                            for (i, row) in rows.iter().enumerate() {
                                for cell in row {
                                    ui.scope(|ui| {
                                        ui.set_max_width(190.0);
                                        line(ui, cell, 13.0, i == 0);
                                    });
                                }
                                ui.end_row();
                            }
                        });
                });
            }
            Block::Text(s) => line(ui, &s, 13.5, false),
            Block::Rule => {
                ui.separator();
            }
            Block::Gap => ui.add_space(4.0),
        });
    }
}

/// Inställningsformuläret. Appen fyller i det som läses från disk och nät.
#[derive(Default)]
pub struct Form {
    /// Nyckeln som skrivs in. Töms när den är sparad.
    pub key: String,
    pub search: String,
    pub models: Vec<String>,
    pub status: Option<Result<String, String>>,
    /// Hämtar modeller eller provar anslutningen.
    pub busy: bool,
    pub keys: Keys,
    pub system_present: bool,
    pub local_port: Option<u16>,
}

#[derive(Default)]
pub struct PanelState {
    pub conv: Conversation,
    pub input: String,
    pub settings: Settings,
    /// Inställningarna visas i stället för samtalet.
    pub show_settings: bool,
    pub form: Form,
    /// "Fråga inte mer i det här samtalet" (bara bygge).
    pub build_no_ask: bool,
    /// Sätt markören i textfältet nästa bild.
    pub focus: bool,
    /// Handledarläget (speglar inställningen).
    pub tutor: bool,
    /// Den senaste ledtrådens styrka i samtalet (0 = ingen än).
    pub hint_level: u8,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PanelAction {
    Send(String),
    Stop,
    NewConversation,
    Permission {
        id: u64,
        choice: Choice,
    },
    Decide {
        id: u64,
        yes: bool,
    },
    Undo(u64),
    Close,
    /// Motorn eller tjänsten ändrades: spara, och börja ett nytt samtal.
    SettingsChanged,
    OpenSettings,
    SaveKey,
    RemoveKey,
    ListModels,
    Test,
    /// Handledarläget slogs på eller av.
    Tutor(bool),
    /// "Ge mig en ledtråd".
    Hint,
    /// "Rätta min lösning".
    Grade,
}

pub struct View<'a> {
    pub topo: &'a Topology,
    pub mode: &'a mut EditMode,
    pub exam: bool,
}

/// Vad som skickas till tjänsten, i klartext.
pub fn privacy_text(s: &Settings, provider: Option<&Provider>) -> String {
    let hidden = tr("Lösenord, delade nycklar och privata nycklar döljs innan något skickas.");
    let what = match (s.effective(), provider) {
        (None, _) => tr("Ingenting skickas förrän du har valt en AI och skrivit en fråga.").into(),
        (Some(EngineKind::System), _) => tr("Dina frågor, ritningen och verktygens svar går till datorns egen agent (goose). Var dess modell körs ställs in i /etc/ai/agent.toml.").into(),
        (Some(_), Some(p)) if p.near() => trf(format!(
            "Dina frågor, ritningen och verktygens svar skickas till {} ({}), på den här datorn eller i det egna nätet.",
            p.name,
            p.address()
        )),
        (Some(_), Some(p)) => trf(format!(
            "Dina frågor, ritningen och verktygens svar skickas till {} ({}) över internet, och tjänstens villkor gäller. Det kan kosta pengar.",
            p.name,
            p.address()
        )),
        (Some(_), None) => tr("Välj en tjänst för att se vart frågorna skickas.").into(),
    };
    format!("{what} {hidden}")
}

pub fn show(ui: &mut Ui, state: &mut PanelState, view: View<'_>) -> Vec<PanelAction> {
    let mut actions = Vec::new();
    header(ui, state, &mut actions);
    if view.exam {
        ui.separator();
        ui.label(if state.tutor {
            tr("Handledaren är avstängd för det här uppdraget: provet eller läraren tillåter den inte.")
        } else {
            tr("Assistenten är avstängd för det här uppdraget.")
        });
        return actions;
    }
    if state.show_settings {
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| settings_view(ui, state, &mut actions));
        return actions;
    }
    let mut tutor = state.tutor;
    if ui
        .checkbox(&mut tutor, tr("Handledare"))
        .on_hover_text(tr(
            "Ledtrådar och frågor i stället för svar. Får läsa och prova men inte ändra.",
        ))
        .changed()
    {
        actions.push(PanelAction::Tutor(tutor));
    }
    if state.tutor {
        ui.weak(tr("Ledtrådar i stället för svar. Ritningen ändrar du själv."));
    }
    ui.horizontal_wrapped(|ui| {
        for m in EditMode::ALL.into_iter().filter(|_| !state.tutor) {
            if ui
                .selectable_label(*view.mode == m, m.label())
                .on_hover_text(m.hint())
                .clicked()
            {
                *view.mode = m;
            }
        }
    });
    ui.separator();
    egui::Panel::bottom("assistant_input")
        .show_separator_line(false)
        .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(0, 6)))
        .show(ui, |ui| input(ui, state, &mut actions));
    egui::CentralPanel::default()
        .frame(egui::Frame::new())
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| conversation(ui, state, view.topo, &mut actions));
        });
    actions
}

fn header(ui: &mut Ui, state: &mut PanelState, actions: &mut Vec<PanelAction>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr("AI-assistenten")).strong().size(15.0));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button(tr("Stäng")).on_hover_text(tr("Ctrl+J")).clicked() {
                actions.push(PanelAction::Close);
            }
            let label = if state.show_settings {
                tr("Till samtalet")
            } else {
                tr("Inställningar")
            };
            if ui.button(label).clicked() {
                if state.show_settings {
                    state.show_settings = false;
                } else {
                    actions.push(PanelAction::OpenSettings);
                }
            }
        });
    });
    // Knappen först från höger, så att ett långt modellnamn kortas i stället för att täcka den.
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_enabled(
                    !state.conv.entries.is_empty(),
                    egui::Button::new(tr("Nytt samtal")),
                )
                .clicked()
            {
                actions.push(PanelAction::NewConversation);
            }
            engine_choice(ui, state, actions);
        });
    });
}

fn engine_name(k: EngineKind) -> &'static str {
    match k {
        EngineKind::System => tr("Systemagenten"),
        EngineKind::Local => tr("Lokal modell"),
        EngineKind::Api => tr("API-tjänst eller egen adress"),
    }
}

fn engines(form: &Form) -> Vec<EngineKind> {
    let mut v = Vec::new();
    if form.system_present {
        v.push(EngineKind::System);
    }
    if form.local_port.is_some() {
        v.push(EngineKind::Local);
    }
    v.push(EngineKind::Api);
    v
}

fn engine_choice(ui: &mut Ui, state: &mut PanelState, actions: &mut Vec<PanelAction>) {
    let current = state.settings.effective();
    let width = (ui.available_width() - 4.0).max(90.0);
    egui::ComboBox::from_id_salt("assistant_engine")
        .selected_text(trl(&state.settings.summary()).into_owned())
        .width(width)
        .truncate()
        .show_ui(ui, |ui| {
            for k in engines(&state.form) {
                if ui.selectable_label(current == Some(k), engine_name(k)).clicked() && current != Some(k) {
                    state.settings.engine = Some(k);
                    state.settings.model.clear();
                    actions.push(PanelAction::SettingsChanged);
                    if k == EngineKind::Api && state.settings.provider.is_empty() {
                        actions.push(PanelAction::OpenSettings);
                    }
                }
            }
        });
}

fn settings_view(ui: &mut Ui, state: &mut PanelState, actions: &mut Vec<PanelAction>) {
    let current = state.settings.effective();
    if current.is_none() {
        ui.label(RichText::new(tr("Kom igång")).strong());
        ui.label(tr("Välj vilken AI som ska svara. Du kan byta när du vill."));
        ui.add_space(4.0);
    }
    ui.label(RichText::new(tr("Motor")).strong());
    if state.form.system_present {
        ui.label(tr("Systemagenten finns på den här datorn."));
    }
    for k in engines(&state.form) {
        if ui.radio(current == Some(k), engine_name(k)).clicked() && current != Some(k) {
            state.settings.engine = Some(k);
            state.settings.model.clear();
            state.form.models.clear();
            actions.push(PanelAction::SettingsChanged);
        }
    }
    ui.add_space(6.0);
    let kind = state.settings.effective();
    if kind == Some(EngineKind::Api) {
        api_settings(ui, state, actions);
    }
    if matches!(kind, Some(EngineKind::Api | EngineKind::Local)) {
        model_settings(ui, state, actions);
    }
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        let ready = kind.is_some() && !state.form.busy;
        if ui
            .add_enabled(ready, design::primary(ui, tr("Prova")))
            .on_hover_text(tr("Kontrollerar att anslutningen fungerar"))
            .clicked()
        {
            actions.push(PanelAction::Test);
        }
        if ui.button(tr("Klar")).clicked() {
            state.show_settings = false;
            state.focus = true;
        }
        if state.form.busy {
            ui.spinner();
        }
    });
    match &state.form.status {
        Some(Ok(m)) => {
            ui.label(trl(m));
        }
        Some(Err(m)) => {
            ui.colored_label(ui.visuals().error_fg_color, trl(m));
        }
        None => {}
    }
    ui.add_space(8.0);
    ui.label(RichText::new(tr("Det här skickas")).strong());
    ui.label(privacy_text(
        &state.settings,
        state.settings.provider().ok().as_ref(),
    ));
}

fn api_settings(ui: &mut Ui, state: &mut PanelState, actions: &mut Vec<PanelAction>) {
    ui.label(RichText::new(tr("Tjänst")).strong());
    let known = providers::known();
    let name = if state.settings.provider == providers::CUSTOM {
        tr("Egen adress").to_string()
    } else {
        known
            .iter()
            .find(|p| p.id == state.settings.provider)
            .map_or_else(|| tr("Välj tjänst").into(), |p| p.name.clone())
    };
    let mut chosen = None;
    egui::ComboBox::from_id_salt("assistant_provider")
        .selected_text(name)
        .width(220.0)
        .show_ui(ui, |ui| {
            if ui
                .selectable_label(state.settings.provider == providers::CUSTOM, tr("Egen adress"))
                .clicked()
            {
                chosen = Some(providers::CUSTOM.to_string());
            }
            for p in &known {
                if ui
                    .selectable_label(state.settings.provider == p.id, &p.name)
                    .clicked()
                {
                    chosen = Some(p.id.clone());
                }
            }
        });
    if let Some(id) = chosen
        && id != state.settings.provider
    {
        state.settings.provider = id;
        state.settings.model.clear();
        state.form.models.clear();
        state.form.key.clear();
        state.form.status = None;
        actions.push(PanelAction::SettingsChanged);
    }
    if state.settings.provider == providers::CUSTOM {
        ui.label(tr("Adress (slutar oftast på /v1):"));
        let r = ui.add(
            egui::TextEdit::singleline(&mut state.settings.base)
                .hint_text("https://exempel.se/v1")
                .desired_width(f32::INFINITY),
        );
        if r.lost_focus() {
            actions.push(PanelAction::SettingsChanged);
        }
    }
    let Some(p) = providers::find(
        &state.settings.provider,
        &state.settings.base,
        state.form.local_port,
    ) else {
        return;
    };
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Nyckel")).strong());
    match state.form.keys.source(&p) {
        Source::File => {
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("En nyckel är sparad."));
                if ui.button(tr("Ta bort nyckeln")).clicked() {
                    actions.push(PanelAction::RemoveKey);
                }
            });
            return;
        }
        Source::Env(var) => {
            ui.label(trf(format!("Nyckeln tas från miljövariabeln {var}.")));
        }
        Source::None => {}
    }
    if p.local {
        ui.label(tr("Behövs oftast inte."));
    }
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.form.key)
                .password(true)
                .hint_text(tr("klistra in nyckeln"))
                .desired_width(200.0),
        );
        if ui
            .add_enabled(
                !state.form.key.trim().is_empty(),
                egui::Button::new(tr("Spara nyckeln")),
            )
            .clicked()
        {
            actions.push(PanelAction::SaveKey);
        }
    });
    if let Some(url) = &p.key_page {
        ui.hyperlink_to(tr("Skapa en nyckel"), url);
    }
}

fn model_settings(ui: &mut Ui, state: &mut PanelState, actions: &mut Vec<PanelAction>) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Modell")).strong());
    ui.horizontal_wrapped(|ui| {
        let r = ui.add(
            egui::TextEdit::singleline(&mut state.settings.model)
                .hint_text(tr("modellens namn"))
                .desired_width(200.0),
        );
        if r.lost_focus() {
            actions.push(PanelAction::SettingsChanged);
        }
        if ui
            .add_enabled(!state.form.busy, egui::Button::new(tr("Hämta modeller")))
            .clicked()
        {
            actions.push(PanelAction::ListModels);
        }
    });
    if state.form.models.is_empty() {
        return;
    }
    ui.add(
        egui::TextEdit::singleline(&mut state.form.search)
            .hint_text(tr("Sök bland modellerna"))
            .desired_width(f32::INFINITY),
    );
    let needle = state.form.search.to_lowercase();
    egui::ScrollArea::vertical()
        .id_salt("assistant_models")
        .max_height(170.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            for m in state
                .form
                .models
                .iter()
                .filter(|m| m.to_lowercase().contains(&needle))
            {
                if ui.selectable_label(state.settings.model == *m, m).clicked() {
                    state.settings.model = m.clone();
                    actions.push(PanelAction::SettingsChanged);
                }
            }
        });
}

fn conversation(ui: &mut Ui, state: &mut PanelState, topo: &Topology, actions: &mut Vec<PanelAction>) {
    if state.conv.entries.is_empty() && state.tutor {
        ui.add_space(8.0);
        ui.label(tr("Fråga om det du kör fast på, eller använd knapparna nedan. Jag svarar med ledtrådar och frågor, inte med lösningen."));
        return;
    }
    if state.conv.entries.is_empty() {
        ui.add_space(8.0);
        ui.label(tr(
            "Skriv vad du vill göra, så ritar, förklarar och felsöker jag. Till exempel:",
        ));
        ui.add_space(4.0);
        for s in suggestions(topo) {
            if ui
                .add(
                    egui::Button::new(s)
                        .wrap()
                        .min_size(egui::vec2(ui.available_width(), 28.0)),
                )
                .clicked()
            {
                actions.push(PanelAction::Send(s.into()));
            }
        }
        return;
    }
    let mut toggle = None;
    for (i, e) in state.conv.entries.iter().enumerate() {
        ui.push_id(i, |ui| match e {
            Entry::You { shown, sent, open } => {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                    .corner_radius(8)
                    .inner_margin(8)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(shown).strong()).wrap());
                        let label = if *open {
                            tr("Dölj det som skickades")
                        } else {
                            tr("Visa det som skickades")
                        };
                        if ui.link(RichText::new(label).small()).clicked() {
                            toggle = Some(i);
                        }
                        if *open {
                            ui.add(egui::Label::new(RichText::new(sent).monospace().small()).wrap());
                        }
                    });
                ui.add_space(4.0);
            }
            Entry::Agent(text) => answer_text(ui, text.trim()),
            Entry::Tool { title, state } => {
                let text = match state {
                    ToolState::Running => RichText::new(format!("{}\u{2026}", trl(title))).weak(),
                    ToolState::Done => RichText::new(trl(title)).weak(),
                    ToolState::Failed => {
                        RichText::new(trf(format!("{title}: misslyckades"))).color(ui.visuals().warn_fg_color)
                    }
                };
                ui.add(egui::Label::new(text.size(12.0)).wrap());
            }
            Entry::Changes { id, lines, undone } => {
                card(ui, tr("Ritningen ändrades"), lines, |ui| {
                    if *undone {
                        ui.weak(tr("Ångrat."));
                    } else if ui.button(tr("Ångra")).clicked() {
                        actions.push(PanelAction::Undo(*id));
                    }
                });
            }
            // Erbjudandet som en ny byggfråga har tagit över.
            Entry::Question(q) if q.answer.as_deref() == Some(REPLACED) => {}
            Entry::Question(q) => question_card(ui, q, &mut state.build_no_ask, actions),
            Entry::Note(n) => {
                ui.add(egui::Label::new(RichText::new(trl(n)).weak()).wrap());
            }
            Entry::Problem(p) => {
                ui.add(egui::Label::new(RichText::new(trl(p)).color(ui.visuals().error_fg_color)).wrap());
            }
        });
    }
    if let Some(i) = toggle {
        state.conv.toggle(i);
    }
    match &state.conv.status {
        Status::Connecting => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak(tr("Ansluter\u{2026}"));
            });
        }
        Status::Working if state.conv.open_question().is_none() => {
            ui.spinner();
        }
        _ => {}
    }
}

fn card(ui: &mut Ui, title: &str, lines: &[String], buttons: impl FnOnce(&mut Ui)) {
    ui.add_space(4.0);
    egui::Frame::group(ui.style())
        .inner_margin(10)
        .corner_radius(8)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(RichText::new(trl(title)).strong()).wrap());
            egui::ScrollArea::vertical()
                .id_salt("card_lines")
                .max_height(180.0)
                .min_scrolled_height(180.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for l in lines {
                        let bullet = if lines.len() > 1 { "\u{2022} " } else { "" };
                        ui.add(egui::Label::new(format!("{bullet}{}", trl(l))).wrap());
                    }
                });
            ui.horizontal_wrapped(buttons);
        });
    ui.add_space(4.0);
}

fn question_card(ui: &mut Ui, q: &Question, no_ask: &mut bool, actions: &mut Vec<PanelAction>) {
    let id = q.id;
    card(ui, &q.title, &q.detail, |ui| {
        if let Some(a) = &q.answer {
            ui.weak(trl(a));
            return;
        }
        if let QuestionKind::Permission { allow_always, .. } = &q.kind {
            if ui.button(tr("Tillåt en gång")).clicked() {
                actions.push(PanelAction::Permission {
                    id,
                    choice: Choice::Once,
                });
            }
            if allow_always.is_some() && ui.button(tr("Tillåt alltid")).clicked() {
                actions.push(PanelAction::Permission {
                    id,
                    choice: Choice::Always,
                });
            }
            if ui.button(tr("Neka")).clicked() {
                actions.push(PanelAction::Permission {
                    id,
                    choice: Choice::Deny,
                });
            }
            return;
        }
        let build = matches!(q.kind, QuestionKind::Build | QuestionKind::Offer);
        let yes = match q.kind {
            QuestionKind::Edits => tr("Gör det"),
            QuestionKind::Build | QuestionKind::Offer => tr("Bygg"),
            _ => tr("Ja"),
        };
        if ui.add(design::primary(ui, yes)).clicked() {
            actions.push(PanelAction::Decide { id, yes: true });
        }
        if ui.button(tr("Nej")).clicked() {
            actions.push(PanelAction::Decide { id, yes: false });
        }
        if build {
            ui.checkbox(no_ask, tr("Fråga inte mer i det här samtalet"));
        }
    });
}

fn input(ui: &mut Ui, state: &mut PanelState, actions: &mut Vec<PanelAction>) {
    let id = egui::Id::unique("assistant_text");
    let focused = ui.memory(|m| m.has_focus(id));
    // Enter skickar, Skift+Enter ger en ny rad.
    let enter = focused
        && ui.input_mut(|i| !i.modifiers.shift && i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
    let r = ui.add(
        egui::TextEdit::multiline(&mut state.input)
            .id(id)
            .hint_text(tr("Skriv här. Enter skickar."))
            .desired_rows(2)
            .desired_width(f32::INFINITY),
    );
    if std::mem::take(&mut state.focus) {
        r.request_focus();
    }
    let busy = state.conv.busy();
    let ready = !busy && !state.input.trim().is_empty();
    if state.tutor {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new(tr("Ge mig en ledtråd")))
                .clicked()
            {
                actions.push(PanelAction::Hint);
            }
            if ui
                .add_enabled(!busy, egui::Button::new(tr("Rätta min lösning")))
                .clicked()
            {
                actions.push(PanelAction::Grade);
            }
        });
    }
    ui.horizontal(|ui| {
        let send = ui.add_enabled(ready, design::primary(ui, tr("Skicka"))).clicked();
        if (send || enter) && ready {
            actions.push(PanelAction::Send(state.input.trim().to_string()));
        }
        if busy && ui.button(tr("Stopp")).clicked() {
            actions.push(PanelAction::Stop);
        }
    });
}

/// Frågan om det bygget som gick fel.
pub fn failure_question(step: &str, command: &str, error: &str) -> String {
    trf(format!(
        "Bygget misslyckades. Förklara varför och hur det rättas.\nSteg: {step}\nKommando: {command}\nFel: {}",
        error.trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Topology};

    #[test]
    fn handledaren_ritas() {
        let ctx = egui::Context::default();
        let mut state = PanelState {
            tutor: true,
            ..PanelState::default()
        };
        let topo = Topology::default();
        let mut mode = EditMode::Direct;
        for exam in [false, true] {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                let view = View {
                    topo: &topo,
                    mode: &mut mode,
                    exam,
                };
                assert!(show(ui, &mut state, view).is_empty());
            });
            out.textures_delta.clear();
        }
        assert_eq!(gate(&Request::Grade, EditMode::Read, false, false), Gate::Pass);
        assert!(matches!(
            gate(&Request::Grade, EditMode::Direct, true, false),
            Gate::Refuse(_)
        ));
    }

    #[test]
    fn besluten_per_lage() {
        let edit = Request::Edit { edits: Vec::new() };
        assert_eq!(gate(&edit, EditMode::Direct, false, false), Gate::Apply);
        assert_eq!(gate(&edit, EditMode::Ask, false, false), Gate::AskEdits);
        assert!(matches!(
            gate(&edit, EditMode::Read, false, false),
            Gate::Refuse(_)
        ));
        // Läsning går alltid, utom under prov.
        assert_eq!(gate(&Request::Check, EditMode::Read, false, false), Gate::Pass);
        assert!(matches!(
            gate(&Request::GetNetwork, EditMode::Direct, true, true),
            Gate::Refuse(_)
        ));
        // Bygge frågar, tills användaren sagt att den inte ska.
        assert!(matches!(
            gate(&Request::Build, EditMode::Direct, false, false),
            Gate::Confirm {
                kind: QuestionKind::Build,
                ..
            }
        ));
        assert_eq!(gate(&Request::Build, EditMode::Direct, false, true), Gate::Pass);
        assert!(matches!(
            gate(&Request::Build, EditMode::Read, false, true),
            Gate::Refuse(_)
        ));
        // Allt annat som ändrar frågar alltid.
        let device = || "a".to_string();
        for r in [
            Request::Teardown,
            Request::FaultTest {
                fel: vec!["switch s1".into()],
                mellan: vec!["pc1,pc2".into()],
                sekunder: None,
                tjanster: Vec::new(),
            },
            Request::StartVm { device: device() },
            Request::ResetPort {
                device: device(),
                iface: "eth0".into(),
            },
            Request::AzureConnect { device: device() },
            Request::AzureDisconnect { device: device() },
            Request::AzureStartVm { device: device() },
            Request::AzureStopVm { device: device() },
            Request::AwsConnect { device: device() },
            Request::AwsDisconnect { device: device() },
            Request::AwsStartInstance { device: device() },
            Request::AwsStopInstance { device: device() },
        ] {
            assert!(
                matches!(
                    gate(&r, EditMode::Direct, false, true),
                    Gate::Confirm {
                        kind: QuestionKind::Action,
                        ..
                    }
                ),
                "{r:?}"
            );
        }
    }

    #[test]
    fn forslag_och_sammanhang() {
        let mut t = Topology::default();
        assert!(suggestions(&t)[0].starts_with("Rita ett litet kontor"));
        t.add_node(NodeKind::Pc, [0.0, 0.0]);
        assert_eq!(suggestions(&t)[0], "Förklara nätet");
        assert_eq!(
            context_line(&t, false, true, EditMode::Ask, &["pc1".into()]),
            "[Ritningen: 1 enheter, 0 kablar; inte byggt; Bygg direkt; Fråga först; markerat: pc1]"
        );
    }

    #[test]
    fn enkel_markdown() {
        let b = markdown("## Nät\n\n- **r1** kör `ip route`\n2. två\n```\nip a\n# inte rubrik");
        assert_eq!(
            b,
            vec![
                Block::Heading(2, vec![Span::Plain("Nät".into())]),
                Block::Gap,
                Block::Item(
                    0,
                    "\u{2022}".into(),
                    vec![
                        Span::Bold("r1".into()),
                        Span::Plain(" kör ".into()),
                        Span::Code("ip route".into())
                    ]
                ),
                Block::Item(0, "2.".into(), vec![Span::Plain("två".into())]),
                Block::Code("ip a\n# inte rubrik".into()),
            ]
        );
        // Ensamma markörer är vanlig text.
        assert_eq!(spans("a ** b `"), vec![Span::Plain("a ** b `".into())]);
    }

    #[test]
    fn tabeller_streck_och_tecken_som_saknas() {
        let plain = |t: &str| vec![Span::Plain(t.into())];
        assert_eq!(
            markdown("| Enhet | Adress |\n|---|:--:|\n| pc1 | 10.0.0.2 |\n---\nklart"),
            vec![
                Block::Table(vec![
                    vec![plain("Enhet"), plain("Adress")],
                    vec![plain("pc1"), plain("10.0.0.2")],
                ]),
                Block::Rule,
                Block::Text(plain("klart")),
            ]
        );
        let known = |c| "åäö".contains(c);
        assert_eq!(
            readable("pc1 \u{2194} pc2 når \u{2705}\u{1f680}", known),
            "pc1 <-> pc2 når OK"
        );
        assert_eq!(readable("\u{2192}", |_| true), "\u{2192}");
    }

    #[test]
    fn text_om_vad_som_skickas() {
        let s = Settings {
            engine: Some(EngineKind::Api),
            ..Settings::default()
        };
        let p = providers::custom("https://api.exempel.se/v1");
        let t = privacy_text(&s, Some(&p));
        assert!(t.contains("api.exempel.se") && t.contains("internet") && t.contains("döljs"));
        let near = providers::custom("http://127.0.0.1:11434/v1");
        assert!(privacy_text(&s, Some(&near)).contains("egna nätet"));
    }

    #[test]
    fn panelen_ritas_i_alla_lagen() {
        let ctx = egui::Context::default();
        let mut state = PanelState::default();
        state.conv.push_changes(vec!["La till pc1.".into()]);
        state
            .conv
            .push_question("Bygga nätet?".into(), Vec::new(), QuestionKind::Build);
        let topo = Topology::default();
        let mut mode = EditMode::Direct;
        for settings in [false, true] {
            state.show_settings = settings;
            let mut got = Vec::new();
            let mut out = ctx.run_ui(Default::default(), |ui| {
                got = show(
                    ui,
                    &mut state,
                    View {
                        topo: &topo,
                        mode: &mut mode,
                        exam: false,
                    },
                );
            });
            out.textures_delta.clear();
            assert!(got.is_empty(), "{got:?}");
        }
    }
}
