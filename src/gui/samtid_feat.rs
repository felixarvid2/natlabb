//! Samtidig redigering i fönstret: dela, ansluta, deltagarna, pekare och markeringar. Själva
//! protokollet och reglerna ligger i `crate::samtid`.

use std::collections::BTreeSet;
use std::time::Instant;

use super::*;
use crate::actions::Cmd;
use crate::samtid::guest::{self, Guest};
use crate::samtid::host::{Host, Note};
use crate::samtid::ops::{self, Change};
use crate::samtid::{Person, Role, Sel, color};

const PRESENCE: Duration = Duration::from_millis(60);
const UNBUILT: &str = "Gäster har ändrat ritningen sedan bygget. Bygg nätet först.";
const DENIED: &str = "Det kan bara värden göra.";

#[derive(Default)]
pub(super) struct SamtidState {
    pub(super) host: Option<Host>,
    pub(super) guest: Option<Guest>,
    /// Det egna som läggs undan medan man är gäst.
    stash: Option<Box<Stash>>,
    dialog: Option<Dialog>,
    pub(super) window: bool,
    /// Ångra och gör om för de egna ändringarna under en delning.
    undo: Vec<Vec<Change>>,
    redo: Vec<Vec<Change>>,
    last_edit: Option<Instant>,
    suggestions: Vec<String>,
    last_presence: Option<Instant>,
    /// Det gäster ändrat som inte byggts. Ligger kvar även när delningen slutat.
    pub(super) changed: BTreeSet<String>,
}

struct Stash {
    topo: Topology,
    path: Option<PathBuf>,
    dirty: bool,
    applied: Option<Topology>,
    before_dry_run: Option<Topology>,
    undo: Vec<Topology>,
    redo: Vec<Topology>,
    exec: Option<Executor>,
    pw: Option<crate::skydd::Password>,
}

enum Dialog {
    Share { name: String },
    Join { target: String, name: String },
}

/// Datorns användarnamn, som förslag i dialogen.
fn own_name() -> String {
    std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .ok()
        .filter(|n| !n.is_empty())
        .or_else(|| {
            // SAFETY: getuid har inga förutsättningar.
            let uid = unsafe { libc::getuid() };
            let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
            passwd.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() > 2 && f[2].parse() == Ok(uid)).then(|| f[0].to_string())
            })
        })
        .unwrap_or_default()
}

/// En fylld cirkel i deltagarens färg (tecknet saknas i typsnittet).
fn dot(ui: &mut egui::Ui, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
    ui.painter().circle_filled(r.center(), 4.5, color);
}

fn rgb(id: u32) -> Color32 {
    let [r, g, b] = color(id);
    Color32::from_rgb(r, g, b)
}

impl App {
    pub(super) fn samtid_active(&self) -> bool {
        self.samtid.host.is_some() || self.samtid.guest.is_some()
    }

    pub(super) fn samtid_guest(&self) -> bool {
        self.samtid.guest.is_some()
    }

    pub(super) fn samtid_share_dialog(&mut self) {
        if self.samtid_active() {
            self.samtid.window = true;
        } else {
            self.samtid.dialog = Some(Dialog::Share { name: own_name() });
        }
    }

    pub(super) fn samtid_join_dialog(&mut self) {
        if self.samtid_active() {
            self.samtid.window = true;
        } else if self.running.is_some() || self.tx.busy() {
            self.toast(tr("Vänta tills bygget är klart."));
        } else if self.acad.win.exam_active() {
            self.toast(tr("Avsluta eller avbryt provet först."));
        } else {
            self.samtid.dialog = Some(Dialog::Join {
                target: String::new(),
                name: own_name(),
            });
        }
    }

    fn samtid_share(&mut self, name: &str) {
        match Host::start(name, &self.topo) {
            Ok(h) => self.samtid_shared(h),
            Err(e) => self.message(tr("Kunde inte dela ritningen"), format!("{e:#}")),
        }
    }

    pub(super) fn samtid_shared(&mut self, host: Host) {
        self.samtid.host = Some(host);
        self.samtid.window = true;
        self.samtid_reset_history();
        if self.mode == Mode::Direct {
            self.mode = Mode::Manual;
            self.pending_since = None;
            self.toast(tr(
                "Bygg direkt stängdes av, så att gästernas ändringar inte byggs utan att du trycker på Bygg.",
            ));
        }
    }

    pub(super) fn samtid_join(&mut self, g: Guest) {
        // En inspelning gäller det egna nätet: den slutar innan värdens ritning tar plats.
        if self.rec.recording() {
            let _ = self.rec_stop(tr("Du anslöt till en delad ritning."));
        }
        // Skriptfönstret skulle annars visa värdens ritning som körbar text.
        self.script = None;
        let stash = Stash {
            topo: std::mem::take(&mut self.topo),
            path: self.path.take(),
            dirty: std::mem::replace(&mut self.dirty, false),
            applied: self.applied.take(),
            before_dry_run: self.before_dry_run.take(),
            undo: std::mem::take(&mut self.undo),
            redo: std::mem::take(&mut self.redo),
            // Utan hjälpprocessen kan inget som värdens ritning säger köras som root här.
            exec: self.exec.take(),
            pw: self.skydd.pw.take(),
        };
        self.samtid.stash = Some(Box::new(stash));
        // Ett pågående AI-svar avbryts, så att det inte fortsätter i värdens ritning.
        self.asst_abort();
        self.samtid.guest = Some(g);
        self.samtid.window = true;
        self.samtid_reset_history();
        self.samtid_clear_view();
        self.status = StatusMap::new();
        self.connect = None;
        self.pending_since = None;
    }

    fn samtid_clear_view(&mut self) {
        self.canvas.selection = Selection::None;
        self.canvas.cable_from = None;
        self.canvas.tool = Tool::Select;
        self.pf.reset();
        self.skip = Skip::Reset;
        self.problems = validate::validate(&self.topo);
        self.want_fit = true;
    }

    fn samtid_reset_history(&mut self) {
        self.samtid.undo.clear();
        self.samtid.redo.clear();
        self.samtid.last_edit = None;
        self.samtid.suggestions.clear();
        self.undo.clear();
        self.redo.clear();
    }

    /// Slutar dela, eller lämnar den ritning man är gäst i.
    pub(super) fn samtid_stop(&mut self) {
        if let Some(mut h) = self.samtid.host.take() {
            h.stop();
            self.samtid.changed.append(&mut h.changed_by_guests);
            self.samtid_reset_history();
        }
        if let Some(mut g) = self.samtid.guest.take() {
            g.leave();
            if let Some(s) = self.samtid.stash.take() {
                self.topo = s.topo;
                self.path = s.path;
                self.dirty = s.dirty;
                self.applied = s.applied;
                self.before_dry_run = s.before_dry_run;
                self.exec = s.exec;
                self.skydd.pw = s.pw;
                self.samtid_reset_history();
                self.undo = s.undo;
                self.redo = s.redo;
                self.samtid_clear_view();
            }
        }
    }

    /// Anropas varje bild innan något ritas: hämtar de andras ändringar.
    pub(super) fn samtid_tick(&mut self, ctx: &egui::Context) {
        // Byggt som ritningen: då har värden sett gästernas ändringar i granskningen.
        if !self.samtid.changed.is_empty()
            && !self.samtid_guest()
            && self.backend != Backend::DryRun
            && let Some(a) = &self.applied
            && direct::same_net(a, &self.topo)
        {
            self.samtid.changed.clear();
        }
        if !self.samtid_active() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(50));
        let selected = self.samtid_selected_name();
        let before = self.topo.clone();
        if let Some(h) = &mut self.samtid.host {
            let notes = h.tick(&mut self.topo);
            self.samtid.changed.append(&mut h.changed_by_guests);
            for n in notes {
                match n {
                    Note::Asks { name, .. } => {
                        self.samtid.window = true;
                        self.toast(trf(format!("{name} vill vara med i ritningen.")));
                    }
                    Note::Joined(name) => self.toast(trf(format!("{name} är med."))),
                    Note::Left(name) => self.toast(trf(format!("{name} kopplades från."))),
                    Note::Suggests(name) => {
                        self.samtid.window = true;
                        self.toast(trf(format!("{name} föreslår ett bygge.")));
                        if !self.samtid.suggestions.contains(&name) {
                            self.samtid.suggestions.push(name);
                        }
                    }
                    Note::Text(t) => self.toast(t),
                }
            }
        }
        if let Some(why) = self.samtid.host.as_ref().and_then(|h| h.ended.clone()) {
            self.samtid_stop();
            self.message(tr("Delningen är slut"), trf(why));
            return;
        }
        if let Some(g) = &mut self.samtid.guest {
            let joined = g.joined;
            let notes = g.tick(&mut self.topo);
            // Första bilden av värdens ritning: visa allt (inte vid återanslutning).
            if g.joined && !joined {
                self.want_fit = true;
            }
            let state = g.state.clone();
            for n in notes {
                self.toast(n);
            }
            // Avslutad före första bilden eller nekad: tillbaka till det egna.
            if let guest::State::Ended(why) = state {
                self.samtid_stop();
                self.message(tr("Delningen är slut"), why);
                return;
            }
        }
        // Fönstret stängs medan man är gäst: det egna måste tillbaka innan frågan om att spara.
        if self.samtid_guest()
            && ctx.input(|i| i.viewport().close_requested())
            && self.samtid.stash.as_ref().is_some_and(|s| s.dirty)
        {
            self.samtid_stop();
            return;
        }
        if self.topo != before {
            self.problems = validate::validate(&self.topo);
            if self.samtid.host.is_some() {
                self.dirty = true;
            }
            self.sanitize_selection();
            if self.canvas.selection == Selection::None
                && let Some(name) = selected
                && self.samtid.host.is_some()
            {
                self.toast(trf(format!("{name} togs bort av någon annan.")));
            }
        }
        // Allt som rör det byggda nätet finns bara hos värden.
        if self.samtid.host.is_some()
            && let Some(a) = &self.applied
            && direct::same_net(a, &self.topo)
        {
            self.samtid.suggestions.clear();
        }
    }

    fn samtid_selected_name(&self) -> Option<String> {
        match self.canvas.selection {
            Selection::Node(n) => self.topo.node(n).map(|n| n.name.clone()),
            Selection::Link(l) => self.topo.link(l).map(|_| tr("Kabeln").to_string()),
            Selection::None => None,
        }
    }

    /// Bygg direkt får inte slås på under en delning.
    pub(super) fn samtid_guard(&mut self) {
        if self.samtid_active() && self.mode == Mode::Direct {
            self.mode = Mode::Manual;
            self.pending_since = None;
            self.confirm_mode = None;
            self.toast(tr("Bygg direkt är avstängt medan ritningen delas."));
        }
    }

    /// Värdens gäster har ändrat något som inte byggts: förhandsgranskningen ska alltid visas.
    pub(super) fn samtid_changed(&self) -> Vec<String> {
        if self.samtid_guest() {
            return Vec::new();
        }
        self.samtid.changed.iter().cloned().collect()
    }

    /// Ritningen som ett root-kommando för `id` får byggas ur: medan gästers ändringar är obyggda
    /// bara det byggda nätet. `None` (med ett besked) = enheten finns inte där.
    pub(super) fn samtid_trusted(&mut self, id: NodeId) -> Option<Topology> {
        if self.samtid_changed().is_empty() {
            return Some(self.topo.clone());
        }
        let built = self.applied.as_ref().filter(|a| a.node(id).is_some()).cloned();
        if built.is_none() {
            self.toast(tr(UNBUILT));
        }
        built
    }

    /// Nej till ett root-kommando som redan är byggt ur ritningen, medan gästers ändringar är obyggda.
    pub(super) fn samtid_unbuilt(&mut self) -> bool {
        let unbuilt = !self.samtid_changed().is_empty();
        if unbuilt {
            self.toast(tr(UNBUILT));
        }
        unbuilt
    }

    /// Får AI:n ändra utan att fråga? Inte medan gästers ändringar är obyggda: det en gäst skrivit
    /// kan styra AI:n.
    pub(super) fn samtid_ai_unasked(&self) -> bool {
        self.samtid_changed().is_empty()
    }

    /// Får en gäst göra det här? Allt annat sköts av värden.
    pub(super) fn samtid_allows(&self, cmd: Cmd) -> bool {
        use Cmd::*;
        !self.samtid_guest()
            || matches!(
                cmd,
                Angra
                    | GorOm
                    | Ordna
                    | TaBort
                    | ExporteraBild
                    | Kontrollera
                    | Oversikt
                    | Grupper
                    | VlanGrupper
                    | Etiketter
                    | Zooma
                    | TemaMorkt
                    | TemaLjust
                    | TemaKontrast
                    | SprakSystem
                    | SprakSvenska
                    | SprakEnglish
                    | AutoAdress
                    | Om
                    | Kortkommandon
                    | Palett
                    | Avsluta
                    | DelaRitningen
                    | AnslutDelad
            )
    }

    pub(super) fn samtid_deny(&mut self) {
        self.toast(tr(DENIED));
    }

    // ---------------------------------------------------------------- ångra

    /// En egen ändring under en delning.
    pub(super) fn samtid_record(&mut self, before: &Topology) {
        let changes = ops::diff(&ops::doc(before), &ops::doc(&self.topo));
        if changes.is_empty() {
            return;
        }
        let s = &mut self.samtid;
        match s.undo.last_mut() {
            Some(group)
                if s.last_edit
                    .is_some_and(|t| t.elapsed() < Duration::from_millis(800)) =>
            {
                group.extend(changes);
            }
            _ => s.undo.push(changes),
        }
        if s.undo.len() > MAX_UNDO {
            s.undo.remove(0);
        }
        s.redo.clear();
        s.last_edit = Some(Instant::now());
    }

    pub(super) fn samtid_can_undo(&self, redo: bool) -> bool {
        if redo {
            !self.samtid.redo.is_empty()
        } else {
            !self.samtid.undo.is_empty()
        }
    }

    pub(super) fn samtid_undo(&mut self, redo: bool) {
        let group = if redo {
            self.samtid.redo.pop()
        } else {
            self.samtid.undo.pop()
        };
        let Some(group) = group else { return };
        let mut doc = ops::doc(&self.topo);
        let (done, skipped) = ops::revert(&mut doc, &group);
        match ops::topology(&doc) {
            Ok(mut t) => {
                t.next_id = self.topo.next_id;
                t.here = self.topo.here;
                self.topo = t;
            }
            Err(e) => return self.message(tr("Kunde inte ångra"), e),
        }
        if skipped > 0 {
            self.toast(tr(
                "Något har ändrats av någon annan sedan dess, och ligger kvar.",
            ));
        }
        if !done.is_empty() {
            if redo {
                self.samtid.undo.push(done);
            } else {
                self.samtid.redo.push(done);
            }
        }
        self.samtid.last_edit = None;
        self.after_history();
    }

    // ---------------------------------------------------------------- ritytan

    /// De andras markeringar och muspekare, ovanpå ritytan. Skickar också de egna.
    pub(super) fn samtid_overlay(&mut self, ui: &mut egui::Ui) {
        if !self.samtid_active() {
            return;
        }
        let rect = self.canvas_rect;
        let zoom = self.canvas.zoom;
        let origin = rect.min + self.canvas.offset;
        let to_screen = |p: [f32; 2]| origin + Vec2::new(p[0], p[1]) * zoom;
        let cursor = ui
            .input(|i| i.pointer.hover_pos())
            .filter(|p| rect.contains(*p))
            .map(|p| {
                let w = (p - origin) / zoom;
                [w.x.round(), w.y.round()]
            });
        let selected = match self.canvas.selection {
            Selection::Node(n) => Some(Sel::Node(n)),
            Selection::Link(l) => Some(Sel::Link(l)),
            Selection::None => None,
        };
        if self.samtid.last_presence.is_none_or(|t| t.elapsed() > PRESENCE) {
            self.samtid.last_presence = Some(Instant::now());
            if let Some(h) = &mut self.samtid.host {
                h.cursor = cursor;
                h.selected = selected;
            }
            if let Some(g) = &mut self.samtid.guest {
                g.presence(cursor, selected);
            }
        }
        let (me, people) = self.samtid_people();
        let painter = ui.painter_at(rect);
        let font = FontId::proportional(12.0);
        for p in people.iter().filter(|p| p.id != me) {
            let col = rgb(p.id);
            let stroke = egui::Stroke::new(2.0, col);
            match p.selected {
                Some(Sel::Node(n)) => {
                    if let Some(n) = self.topo.node(n) {
                        let c = to_screen(n.pos);
                        let r = egui::Rect::from_center_size(c, Vec2::splat(64.0 * zoom));
                        painter.rect_stroke(r, 8.0, stroke, egui::StrokeKind::Outside);
                        painter.text(r.right_top(), Align2::LEFT_BOTTOM, &p.name, font.clone(), col);
                    }
                }
                Some(Sel::Link(l)) => {
                    let ends = self
                        .topo
                        .link(l)
                        .and_then(|l| Some((self.topo.node(l.a.node)?.pos, self.topo.node(l.b.node)?.pos)));
                    if let Some((a, b)) = ends {
                        let (a, b) = (to_screen(a), to_screen(b));
                        painter.line_segment([a, b], egui::Stroke::new(4.0, col.gamma_multiply(0.5)));
                        let mid = a + (b - a) / 2.0;
                        painter.text(mid, Align2::CENTER_BOTTOM, &p.name, font.clone(), col);
                    }
                }
                None => {}
            }
            if let Some(at) = p.cursor {
                let at = to_screen(at);
                let tip = vec![at, at + Vec2::new(0.0, 16.0), at + Vec2::new(11.0, 11.0)];
                painter.add(egui::Shape::convex_polygon(
                    tip,
                    col,
                    egui::Stroke::new(1.0, Color32::WHITE),
                ));
                painter.text(
                    at + Vec2::new(12.0, 14.0),
                    Align2::LEFT_TOP,
                    &p.name,
                    font.clone(),
                    col,
                );
            }
        }
    }

    fn samtid_people(&self) -> (u32, Vec<Person>) {
        if let Some(h) = &self.samtid.host {
            (0, h.people())
        } else if let Some(g) = &self.samtid.guest {
            (g.you, g.people.clone())
        } else {
            (0, Vec::new())
        }
    }

    // ---------------------------------------------------------------- fönstren

    /// Raden överst som säger att ritningen delas, eller att man är gäst.
    pub(super) fn samtid_banner(&mut self, ui: &mut egui::Ui) {
        if !self.samtid_active() {
            return;
        }
        let (mut stop, mut open, mut suggest) = (false, false, false);
        egui::Panel::top("samtid_rad").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(g) = &self.samtid.guest {
                    let col = match g.state {
                        guest::State::Active => Color32::from_rgb(70, 180, 90),
                        _ => Color32::from_rgb(230, 180, 80),
                    };
                    dot(ui, col);
                    let text = match &g.state {
                        guest::State::Connecting => trf(format!("Ansluter till {}…", g.target)),
                        guest::State::Waiting => tr("Väntar på att värden släpper in dig…").to_string(),
                        guest::State::Retrying => {
                            tr("Anslutningen tappades. Försöker igen…").to_string()
                        }
                        _ => {
                            let host = g.people.iter().find(|p| p.id == 0).map(|p| p.name.clone());
                            trf(format!(
                                "Du är gäst i {}s ritning ({}). Bygg, konsoler och filer finns bara hos värden.",
                                host.unwrap_or_default(),
                                tr(g.role.label())
                            ))
                        }
                    };
                    ui.label(RichText::new(text).strong());
                    if g.state == guest::State::Active && ui.button(tr("Föreslå bygge")).clicked() {
                        suggest = true;
                    }
                    open = ui.button(tr("Deltagare")).clicked();
                    stop = ui.button(tr("Lämna")).clicked();
                } else if let Some(h) = &self.samtid.host {
                    let guests = h.people().len() - 1;
                    ui.label(RichText::new(trf(format!("Du delar ritningen. Gäster: {guests}."))).strong());
                    open = ui.button(tr("Deltagare")).clicked();
                    stop = ui.button(tr("Sluta dela")).clicked();
                }
            });
        });
        if open {
            self.samtid.window = !self.samtid.window;
        }
        if suggest && let Some(g) = &mut self.samtid.guest {
            g.suggest_build();
            self.toast(tr("Förslaget är skickat till värden."));
        }
        if stop {
            self.samtid_stop();
        }
    }

    pub(super) fn samtid_windows(&mut self, ctx: &egui::Context) {
        self.samtid_dialogs(ctx);
        if !self.samtid_active() || !self.samtid.window {
            return;
        }
        let (me, people) = self.samtid_people();
        let waiting = self.samtid.host.as_ref().map(Host::waiting).unwrap_or_default();
        let changed = self.samtid_changed();
        let hosting = self.samtid.host.is_some();
        // Tills värden släppt in finns inga deltagare att visa.
        let not_in = self
            .samtid
            .guest
            .as_ref()
            .filter(|g| !g.joined)
            .map(|_| tr("Värden ska släppa in dig. Vänta."));
        let mut open = true;
        let mut approve = None;
        let mut deny = None;
        let mut role = None;
        let mut go = None;
        let mut build = false;
        let mut dismiss = false;
        egui::Window::new(tr("Delad ritning"))
            .open(&mut open)
            .default_width(360.0)
            .anchor(Align2::RIGHT_TOP, Vec2::new(-340.0, 110.0))
            .show(ctx, |ui| {
                if let Some(state) = not_in {
                    ui.label(state);
                }
                for (id, name, ssh) in &waiting {
                    ui.separator();
                    ui.label(RichText::new(trf(format!("{name} vill vara med"))).strong());
                    let from = ssh.split_whitespace().next().unwrap_or_default();
                    if from.is_empty() {
                        ui.weak(tr("Anslutningen kom från den här datorn, inte genom ssh."));
                    } else {
                        ui.weak(trf(format!("ssh från {from}")));
                    }
                    ui.horizontal(|ui| {
                        if ui.button(tr("Får rita")).clicked() {
                            approve = Some((*id, Role::Edit));
                        }
                        if ui.button(tr("Bara titta")).clicked() {
                            approve = Some((*id, Role::View));
                        }
                        if ui.button(tr("Neka")).clicked() {
                            deny = Some((*id, "Värden släppte inte in dig."));
                        }
                    });
                }
                if !self.samtid.suggestions.is_empty() {
                    ui.separator();
                    let who = self.samtid.suggestions.join(", ");
                    ui.label(trf(format!("Föreslår bygge: {who}")));
                    ui.horizontal(|ui| {
                        build = ui.button(tr("Bygg…")).clicked();
                        dismiss = ui.button(tr("Avfärda")).clicked();
                    });
                }
                if !changed.is_empty() {
                    ui.weak(trf(format!("Ändrat av gäster: {}", changed.join(", "))));
                }
                ui.separator();
                for p in &people {
                    ui.horizontal(|ui| {
                        dot(ui, rgb(p.id));
                        let you = if p.id == me { tr(" (du)") } else { "" };
                        ui.label(format!("{}{you}", p.name));
                        if hosting && p.id != 0 {
                            let mut r = p.role;
                            egui::ComboBox::from_id_salt(("roll", p.id))
                                .selected_text(tr(r.label()))
                                .width(90.0)
                                .show_ui(ui, |ui| {
                                    for x in [Role::Edit, Role::View] {
                                        ui.selectable_value(&mut r, x, tr(x.label()));
                                    }
                                });
                            if r != p.role {
                                role = Some((p.id, r));
                            }
                            if ui.button(tr("Koppla bort")).clicked() {
                                deny = Some((p.id, "Värden kopplade bort dig."));
                            }
                        } else {
                            ui.weak(tr(p.role.label()));
                        }
                    });
                    let marked = match p.selected {
                        Some(Sel::Node(n)) => self.topo.node(n).map(|x| (n, x.name.clone())),
                        Some(Sel::Link(l)) => self.topo.link(l).and_then(|l| {
                            let a = self.topo.node(l.a.node)?;
                            let b = self.topo.node(l.b.node)?;
                            Some((l.a.node, trf(format!("kabeln {} och {}", a.name, b.name))))
                        }),
                        None => None,
                    };
                    if let Some((node, what)) = marked
                        && p.id != me
                    {
                        ui.horizontal(|ui| {
                            ui.add_space(18.0);
                            ui.weak(trf(format!("har markerat {what}")));
                            if ui.small_button(tr("Gå till")).clicked() {
                                go = Some(node);
                            }
                        });
                    }
                }
                if hosting {
                    ui.separator();
                    ui.weak(tr(
                        "Gästen loggar in på den här datorn med ssh som du. Handboken visar under Rita tillsammans hur en nyckel låses till bara delningen.",
                    ));
                }
            });
        if !open {
            self.samtid.window = false;
        }
        if let Some((id, r)) = approve
            && let Some(h) = &mut self.samtid.host
        {
            h.approve(id, r, &mut self.topo);
        }
        if let Some(h) = &mut self.samtid.host {
            if let Some((id, why)) = deny {
                h.kick(id, why);
            }
            if let Some((id, r)) = role {
                h.set_role(id, r);
            }
        }
        if let Some(n) = go {
            self.jump_to(n);
        }
        if dismiss || build {
            self.samtid.suggestions.clear();
        }
        if build {
            self.run_cmd(Cmd::Bygg);
        }
    }

    fn samtid_dialogs(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.samtid.dialog.take() else {
            return;
        };
        let mut done = None;
        let title = match d {
            Dialog::Share { .. } => tr("Dela ritningen"),
            Dialog::Join { .. } => tr("Anslut till en delad ritning"),
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(460.0);
                let ok = match &mut d {
                    Dialog::Share { name } => {
                        ui.label(tr(
                            "Andra kan då rita med dig från sina egna datorer. De loggar in med ssh som samma användare \
                             som du, och du godkänner var och en. Ingen nätverksport öppnas.",
                        ));
                        ui.label(tr("Ditt namn"));
                        ui.text_edit_singleline(name);
                        ui.weak(tr("Bygg direkt stängs av medan du delar."));
                        !name.trim().is_empty()
                    }
                    Dialog::Join { target, name } => {
                        ui.label(tr(
                            "Din egen ritning läggs undan och kommer tillbaka när du lämnar. Du kan inte bygga \
                             värdens ritning.",
                        ));
                        ui.label(tr("Värddatorn (användare@dator)"));
                        ui.text_edit_singleline(target);
                        ui.label(tr("Ditt namn"));
                        ui.text_edit_singleline(name);
                        ui.weak(tr(
                            "Din ssh-nyckel måste redan gå att använda utan frågor, och värdnyckeln vara godkänd.",
                        ));
                        !target.trim().is_empty() && !name.trim().is_empty()
                    }
                };
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let label = match d {
                        Dialog::Share { .. } => tr("Dela"),
                        Dialog::Join { .. } => tr("Anslut"),
                    };
                    if ui.add_enabled(ok, egui::Button::new(label)).clicked() {
                        done = Some(true);
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        done = Some(false);
                    }
                });
            });
        match done {
            None => self.samtid.dialog = Some(d),
            Some(false) => {}
            Some(true) => match d {
                Dialog::Share { name } => self.samtid_share(&name),
                Dialog::Join { target, name } => match Guest::new(target.trim(), &name) {
                    Ok(g) => self.samtid_join(g),
                    Err(e) => {
                        self.message(tr("Kunde inte ansluta"), e);
                        self.samtid.dialog = Some(Dialog::Join { target, name });
                    }
                },
            },
        }
    }
}
