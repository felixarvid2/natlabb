//! Huvudfönstret: `App` och orkestreringen av en bild (`eframe::App::ui`). Själva koden är delad
//! efter ansvar i modulerna nedan; funktionerna är `impl App`-block som delar tillståndet i `state.rs`.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontId, Key, Modifiers, RichText, Sense, Vec2};
use serde::{Deserialize, Serialize};

use super::assistant_panel::EditMode;
use super::bottom::{self, BottomAction, BottomCtx, BottomState, Capture, LogStatus, Tab};
use super::canvas::{self, CanvasAction, CanvasState, LiveView, Selection, Tool};
use super::inspector::{self, InspectorAction, InspectorInfo};
use super::overview_win::Theme;
use super::tutorial::Highlight;
use crate::capture;
use crate::discover::{self, Discovered};
use crate::exec::{Backend, Event, Executor};
use crate::helper::JobId;
use crate::i18n::{self, Language, tr, trf, trl};
use crate::model::{LinkId, NodeId, NodeKind, Topology};
use crate::plan::{self, Plan, PlanOptions, ScriptKind};
use crate::status::{self, StatusMap};
use crate::templates;
use crate::validate::{self, Problem};

#[path = "../ai_feat.rs"]
mod ai_feat;
mod alarms;
#[path = "../aws_feat.rs"]
mod aws_feat;
#[path = "../azure_feat.rs"]
mod azure_feat;
#[path = "../capture_feat.rs"]
mod capture_feat;
#[path = "../container_feat.rs"]
mod container_feat;
#[path = "../direct.rs"]
mod direct;
#[path = "../features.rs"]
mod features;
#[path = "../flode_feat.rs"]
mod flode_feat;
#[path = "../inspelning_feat.rs"]
mod inspelning_feat;
#[path = "../iot_feat.rs"]
mod iot_feat;
#[path = "../k8s_feat.rs"]
mod k8s_feat;
#[path = "../kommandorad_feat.rs"]
mod kommandorad_feat;
#[path = "../labbtest_feat.rs"]
pub(super) mod labbtest_feat;
#[path = "../live_feat.rs"]
mod live_feat;
#[path = "../matvarden_feat.rs"]
mod matvarden_feat;
#[path = "../mcast_win.rs"]
mod mcast_win;
#[path = "../modbus_feat.rs"]
mod modbus_feat;
#[path = "../netbox_feat.rs"]
mod netbox_feat;
#[path = "../portal_feat.rs"]
mod portal_feat;
#[path = "../sdwan_feat.rs"]
mod sdwan_feat;
#[path = "../siem_feat.rs"]
mod siem_feat;
#[path = "../skydd_feat.rs"]
mod skydd_feat;
#[path = "../speedtest_feat.rs"]
mod speedtest_feat;
#[path = "../ssh_feat.rs"]
mod ssh_feat;
#[path = "../trace_feat.rs"]
mod trace_feat;
#[path = "../trafik_feat.rs"]
mod trafik_feat;
#[path = "../updater.rs"]
mod updater;
#[path = "../voip_feat.rs"]
mod voip_feat;
#[path = "../waf_feat.rs"]
mod waf_feat;
#[path = "../zt_feat.rs"]
mod zt_feat;

mod actions;
mod assistant;
mod build;
mod dialogs;
mod events;
mod faulttest;
mod helpers;
mod interop;
mod jobs;
mod keyboard;
mod machines_feat;
mod menu;
mod overview;
mod palette;
mod panel_actions;
mod persistence;
mod planning;
mod report_export;
#[path = "../samtid_feat.rs"]
mod samtid_feat;
#[cfg(test)]
mod samtid_tests;
mod snapshots;
mod state;
mod toolbar;
mod transaction;
mod windows;

use helpers::*;
use persistence::*;
pub use state::App;
use state::*;
use transaction::*;
use windows::*;

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let dt = ctx.input(|i| i.stable_dt).min(0.5);
        // De andras ändringar tas in först, så att de inte räknas som egna.
        self.samtid_tick(&ctx);
        let before = self.topo.clone();

        self.ov_theme(&ctx);
        // Anslutning: först efter en ritad bild med texten "Väntar på lösenord…".
        match self.connect.take() {
            Some((then, 1)) => self.do_connect(then),
            Some((then, _)) => {
                self.connect = Some((then, 1));
                ctx.request_repaint();
            }
            None => {}
        }
        self.handle_events();
        self.tx_tick(&ctx);
        self.poll_discover(&ctx);
        // Uppspelningen har ett eget fönster. Stängs programmet med osparade
        // ändringar lämnas den, så att frågan om att spara syns.
        if self.rec.playing() && ctx.input(|i| i.viewport().close_requested()) && self.dirty {
            self.leave_playback();
        }
        if self.rec.playing() {
            self.control_tick(&ctx);
            self.playback_ui(ui);
            return;
        }
        self.poll_status(dt);
        if !self.feat.welcome {
            self.shortcuts(&ctx);
        }

        // Stäng fönstret.
        if ctx.input(|i| i.viewport().close_requested()) && self.dirty && !self.quit_ok {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.feat.welcome = false;
            self.ask_save = Some(After::Quit);
        }
        if self.quit_ok {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        let changed_since_build = self
            .applied
            .as_ref()
            .map_or(!self.topo.nodes.is_empty(), |a| !direct::same_net(a, &self.topo));

        let panel = egui::Frame::side_top_panel(ui.style());
        egui::Panel::top("menu")
            .frame(panel.inner_margin(egui::Margin::symmetric(12, 6)))
            .show(ui, |ui| self.menu(ui));
        egui::Panel::top("toolbar")
            .frame(panel.inner_margin(egui::Margin::symmetric(12, 8)))
            .show(ui, |ui| self.toolbar(ui, changed_since_build));
        self.update_banner(ui);
        self.samtid_banner(ui);
        egui::Panel::left("tools")
            .resizable(false)
            .frame(panel.inner_margin(egui::Margin::symmetric(10, 10)))
            .exact_size(222.0)
            .show(ui, |ui| self.tools_panel(ui));
        if !self.samtid_guest() {
            self.assistant_panel(ui, panel);
        }
        let mut ins_actions = Vec::new();
        let missing_wg = self.wg_missing();
        // Utan plats för båda viker inspektören för assistenten tills något markeras.
        let hide_inspector = self.prefs.ai_panel
            && self.canvas.selection == Selection::None
            && ui.available_width() < 320.0 + 640.0;
        if !hide_inspector {
            egui::Panel::right("inspector")
                .resizable(true)
                .frame(panel.inner_margin(egui::Margin::symmetric(14, 8)))
                .default_size(320.0)
                .min_size(270.0)
                .max_size((ui.available_width() - 320.0).max(270.0))
                .show(ui, |ui| {
                    self.feat.rects.retain(|(h, _)| *h != Highlight::Inspector);
                    self.feat.rects.push((Highlight::Inspector, ui.max_rect()));
                    let data_lab = self.journal_key();
                    let info = InspectorInfo {
                        ssh_ports: &self.ssh.served.ports,
                        rest_ports: &self.ssh.served.rest_ports,
                        gnmi_ports: &self.ssh.served.gnmi_ports,
                        guest: self.samtid_guest(),
                        data_lab: &data_lab,
                        k8s: &self.k8s.status,
                        applied: self.applied.is_some(),
                        status: &self.status,
                        stp: &self.stp,
                        problems: &self.problems,
                        reads: &self.live.out,
                        az: azure_feat::az_ui(&self.az, missing_wg, self.mode == Mode::Manual),
                        aws: aws_feat::aws_ui(&self.aw.win),
                        vm: inspector::VmUi {
                            downloads: &self.feat.dl_view,
                            running: &self.feat.run_set,
                            starting: &self.feat.start_set,
                            live: &self.feat.vm_live,
                            missing_qemu: self.feat.qemu_missing,
                        },
                    };
                    ins_actions = inspector::show(ui, &mut self.topo, self.canvas.selection, &info);
                });
        }
        let mut bottom_actions = Vec::new();
        egui::Panel::bottom("bottom")
            .resizable(true)
            .frame(panel.inner_margin(egui::Margin::symmetric(10, 7)))
            .default_size(170.0)
            .min_size(110.0)
            .max_size((ui.available_height() - 220.0).max(110.0))
            .show(ui, |ui| {
                let cx = BottomCtx {
                    topo: &self.topo,
                    problems: &self.problems,
                };
                bottom_actions = bottom::show(ui, &mut self.bottom, &cx);
            });
        egui::Panel::bottom("canvas_bar")
            .frame(panel.inner_margin(egui::Margin::symmetric(10, 5)))
            .show(ui, |ui| self.canvas_bar(ui));
        let mut canvas_actions = Vec::new();
        egui::CentralPanel::default()
            .frame(egui::Frame::new())
            .show(ui, |ui| {
                let previous = self.canvas_rect;
                self.canvas_rect = ui.available_rect_before_wrap();
                if self.want_fit {
                    self.want_fit = false;
                    canvas::zoom_to_fit(&mut self.canvas, &self.topo, self.canvas_rect);
                } else if previous.is_positive() && previous.size() != self.canvas_rect.size() {
                    canvas::resize(&mut self.canvas, &self.topo, previous, self.canvas_rect);
                }
                let dhcp_servers: std::collections::HashSet<NodeId> = self
                    .topo
                    .nodes
                    .iter()
                    .filter(|n| !n.ns.dhcp_servers.is_empty())
                    .map(|n| n.id)
                    .collect();
                let groups: &[crate::overview::Group] =
                    self.ov.groups.as_ref().map_or(&[], |(_, g)| g.as_slice());
                let problems = self.problems_and_alarms();
                let mut marked = self.siem.win.marked(&self.topo);
                let (hurt, cut) = self.whatif.highlight(&self.topo);
                marked.extend(hurt);
                // Bara "Vad händer om?" skriver på kablarna i det vanliga läget.
                if !self.rec.playing() {
                    self.canvas.link_notes = cut.into_iter().collect();
                }
                let live = LiveView {
                    applied: self.applied.is_some(),
                    status: &self.status,
                    stp: &self.stp,
                    activity: &self.activity,
                    problems: &problems,
                    running_vms: &self.feat.run_set,
                    azure: &self.az.badge,
                    trace: self.tr.highlight.as_ref(),
                    dhcp_servers: &dhcp_servers,
                    flow: self.pf.cursor.as_ref(),
                    groups,
                    marked: &marked,
                };
                self.canvas.k8s_pods = self.k8s.pods(&self.topo);
                canvas_actions = canvas::show(ui, &mut self.topo, &mut self.canvas, &live);
                self.samtid_overlay(ui);
            });

        self.canvas_actions(canvas_actions);
        self.inspector_actions(&ctx, ins_actions);
        self.bottom_actions(bottom_actions);
        self.dialogs(&ctx);
        self.skydd_ui(&ctx);
        self.palette_window(&ctx);
        self.academy_dialogs(&ctx);
        self.tx_dialogs(&ctx);
        self.journal_window(&ctx);
        self.report_dialog(&ctx);
        self.snapshot_windows(&ctx);
        // En gäst får inget av det som kör program eller ansluter någonstans utifrån värdens ritning.
        let guest = self.samtid_guest();
        if !guest {
            self.machines_tick(&ctx);
            self.interop_dialog(&ctx);
        }
        self.rec_tick(&ctx);
        self.rec_windows(&ctx);
        self.direct_dialogs(&ctx);
        self.samtid_windows(&ctx);
        self.update_windows(&ctx);
        self.poll_update(&ctx);
        if let Some(r) = self.bottom.console_tab_rect {
            self.feat.rects.retain(|(h, _)| *h != Highlight::ConsoleTab);
            self.feat.rects.push((Highlight::ConsoleTab, r));
        }
        if !self.bottom.consoles.is_empty() {
            self.feat.tut_console = true;
        }
        self.feat_tick(&ctx);
        if !guest {
            self.az_tick(&ctx);
            self.aws_tick(&ctx);
            self.alarm_tick();
            self.live_tick(&ctx);
        }
        self.capture_windows(&ctx);
        self.ai_windows(&ctx);
        self.assistant_tick(&ctx);
        self.exam_guard();
        self.trace_windows(&ctx);
        self.speedtest_windows(&ctx);
        self.traffic_windows(&ctx);
        self.flow_windows(&ctx);
        self.voip_windows(&ctx);
        self.zt_windows(&ctx);
        self.waf_windows(&ctx);
        self.siem_window(&ctx);
        self.netbox_window(&ctx);
        self.labbtest_windows(&ctx);
        self.metrics_windows(&ctx);
        self.grafana_tick(&ctx);
        self.iot_windows(&ctx);
        self.modbus_windows(&ctx);
        self.kommandorad_windows(&ctx);
        self.multicast_windows(&ctx);
        self.az_help_window(&ctx);
        self.az_window(&ctx);
        self.aws_help_window(&ctx);
        self.aws_window(&ctx);
        if !guest {
            self.ct_windows(&ctx);
            self.k8s_tick(&ctx);
        }
        self.k8s_window(&ctx);
        self.sdwan_window(&ctx);
        self.portal_window(&ctx);
        self.feat_windows(&ctx);
        self.packetflow_windows(&ctx);
        self.faulttest_windows(&ctx);
        self.planning_windows(&ctx);
        self.academy_windows(&ctx);
        self.overview_windows(&ctx);

        // Testerna följer med ett namnbyte i inspektorn. Var det allt som ändrades blir det inget
        // eget ångra-steg: ångrar man namnbytet är testerna också de gamla.
        let only_rename = self.topo == before;
        // I en delad ritning gör värden det åt gästen, som inte får ändra testerna.
        if !self.samtid_guest() && labbtest_feat::apply_rename(&ctx, &mut self.topo) && only_rename {
            self.skip = Skip::NoPush;
        }
        // Ändringar: ångra-steg, smutsflagga, kontroller.
        if self.topo != before {
            // Det användaren själv ändrar får SSH servera.
            if !self.feat.from_ai && self.skip != Skip::Reset && !guest {
                self.ssh_edited(&before);
            }
            if std::mem::take(&mut self.feat.from_ai) {
                // AI-ändringar får inga automatiska adresser.
            } else if self.skip == Skip::None {
                self.note_changes(&before);
            }
            if self.samtid_active() && self.skip == Skip::None {
                self.samtid_record(&before);
            }
            if !direct::same_net(&before, &self.topo) {
                self.pending_since = Some(Instant::now());
            }
            self.sanitize_selection();
            match std::mem::replace(&mut self.skip, Skip::None) {
                Skip::Reset => {}
                Skip::NoPush => self.dirty = true,
                Skip::None if self.samtid_active() => {
                    // Ångra under en delning går genom de egna ändringarna (samtid_record).
                    self.dirty = !guest;
                }
                Skip::None => {
                    if self
                        .last_edit
                        .is_none_or(|t| t.elapsed() > Duration::from_millis(800))
                    {
                        self.undo.push(before);
                        if self.undo.len() > MAX_UNDO {
                            self.undo.remove(0);
                        }
                    }
                    self.last_edit = Some(Instant::now());
                    self.redo.clear();
                    self.dirty = true;
                }
            }
            self.problems = validate::validate(&self.topo);
        } else {
            self.skip = Skip::None;
        }

        // Assistentens ändringar byggs inte utan att användaren har sagt ja.
        if std::mem::take(&mut self.asst.hold_build) {
            self.pending_since = None;
        }
        self.samtid_guard();
        self.ssh_tick(&ctx);
        self.direct_tick(&ctx);
        let title = self.title();
        if title != self.last_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.last_title = title;
        }
        if self.applied.is_some() || self.running.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, PREFS_KEY, &self.prefs);
    }
}
