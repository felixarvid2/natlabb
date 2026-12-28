//! Inspelning i fönstret: spela in det byggda nätet, listan över inspelningar
//! och uppspelningsläget. Inspelaren får samma avläsning av gränssnitten som
//! ritytan och en full avläsning på en egen tråd då och då.
//!
//! Uppspelningsläget ritar ett eget fönster med den inspelade ritningen och rör
//! varken den riktiga ritningen eller nätet: `ui` går hit i stället för till
//! det vanliga fönstret.

use std::sync::Arc;
use std::sync::mpsc::TryRecvError;

use super::*;
use crate::control::{Pending, Request, Response};
use crate::inspelning::{self, Cursor, Event, EventKind, NoteKind, Recorder, Recording, State};
use crate::status::IfStatus;

const UNSAVED: &str = "Spara ritningen först (Arkiv, Spara). Inspelningarna läggs bredvid labbfilen.";
/// Kortaste tiden mellan två fulla avläsningar.
const FULL_EVERY: Duration = Duration::from_secs(3);
const SPEEDS: [f64; 3] = [1.0, 4.0, 16.0];

struct Active {
    rec: Recorder,
    lab: PathBuf,
    started: Instant,
    /// Det senast byggda nätet, som läses av.
    built: Topology,
    rx: Option<Receiver<State>>,
    read_at: Option<Instant>,
    took: Duration,
    status_at: Option<Instant>,
    written_at: Option<Instant>,
    running: bool,
}

impl Active {
    fn t(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

struct Playback {
    rec: Arc<Recording>,
    name: String,
    /// Tiden i millisekunder.
    t: f64,
    playing: bool,
    speed: f64,
    cursor: Cursor,
    /// Den inspelade ritningen som visas, och vilken i ordningen den är.
    topo: Topology,
    topo_nr: Option<usize>,
    canvas: CanvasState,
    fit: bool,
    /// Ritytans yta förra bilden: panelerna får sin storlek efter första.
    rect: egui::Rect,
}

impl Playback {
    fn seek(&mut self, t: f64) {
        self.t = t.clamp(0.0, self.rec.duration as f64);
    }
}

#[derive(Default)]
pub(super) struct RecState {
    active: Option<Active>,
    play: Option<Box<Playback>>,
    loading: Option<(String, Receiver<Result<Recording, String>>)>,
    list_open: bool,
    rows: Vec<inspelning::Entry>,
    status: Option<String>,
    /// Texten i bokmärkesrutan, när den är öppen.
    mark: Option<String>,
}

impl RecState {
    pub(super) fn recording(&self) -> bool {
        self.active.is_some()
    }

    pub(super) fn playing(&self) -> bool {
        self.play.is_some()
    }
}

/// Enheterna som en avläsning säger något om.
fn read_names(t: &Topology) -> Vec<String> {
    t.nodes
        .iter()
        .filter(|n| n.kind.is_switch() || n.netns().is_some() || n.kind == NodeKind::Host)
        .map(|n| n.name.clone())
        .collect()
}

fn answer(ok: bool, message: impl Into<String>, data: serde_json::Value) -> Response {
    Response {
        ok,
        message: message.into(),
        data,
    }
}

impl App {
    /// En pågående inspelning bredvid `lab`, utan ett byggt nät att läsa av.
    #[cfg(test)]
    pub(super) fn rec_fake(&mut self, lab: &std::path::Path) -> PathBuf {
        let rec = Recorder::create(lab, &self.topo, 1).unwrap();
        let path = rec.path().to_path_buf();
        self.rec.active = Some(Active {
            rec,
            lab: lab.to_path_buf(),
            started: Instant::now(),
            built: self.topo.clone(),
            rx: None,
            read_at: None,
            took: Duration::ZERO,
            status_at: None,
            written_at: None,
            running: false,
        });
        path
    }

    pub(super) fn rec_start(&mut self) -> Result<String, String> {
        if self.rec.active.is_some() {
            return Err(tr("En inspelning pågår redan.").into());
        }
        if self.acad.win.exam_active() {
            return Err(tr("Avsluta eller avbryt provet först.").into());
        }
        if self.samtid_guest() {
            // Ritningen är värdens och hör inte till det nät som är byggt här.
            return Err(tr("Du är gäst i någon annans ritning. Bara värden kan spela in.").into());
        }
        let Some(built) = self.applied.clone() else {
            return Err(tr("Bygg nätet först, det är det byggda nätet som spelas in.").into());
        };
        if self.backend == Backend::DryRun {
            return Err(tr("En torrkörning har inget nät att spela in.").into());
        }
        if self.live_exec().is_none() {
            return Err(tr("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.").into());
        }
        let lab = self.path.clone().ok_or_else(|| tr(UNSAVED).to_string())?;
        let rec = Recorder::create(&lab, &self.topo, crate::journal::now()).map_err(|e| format!("{e:#}"))?;
        let name = rec.name();
        self.rec.active = Some(Active {
            rec,
            lab,
            started: Instant::now(),
            built,
            rx: None,
            read_at: None,
            took: Duration::ZERO,
            status_at: None,
            written_at: None,
            running: self.running.is_some(),
        });
        Ok(trf(format!("Spelar in {name}.")))
    }

    pub(super) fn rec_stop(&mut self, reason: &str) -> Result<String, String> {
        let Some(mut a) = self.rec.active.take() else {
            return Err(tr("Ingen inspelning pågår.").into());
        };
        // Det sista som har ändrats ska med.
        let t = a.t();
        let r = a
            .rec
            .drawing(t, &self.topo)
            .and_then(|()| a.rec.commit(t))
            .and_then(|()| a.rec.stop(t, reason));
        let name = a.rec.name();
        self.rec_refresh();
        r.map_err(|e| format!("{e:#}"))?;
        Ok(trf(format!("Sparade inspelningen {name}.")))
    }

    pub(super) fn rec_start_clicked(&mut self) {
        match self.rec_start() {
            Ok(m) => self.toast(m),
            Err(m) => self.message("Spela in", m),
        }
    }

    pub(super) fn rec_stop_clicked(&mut self) {
        match self.rec_stop("Stoppad") {
            Ok(m) => self.toast(m),
            Err(m) => self.message("Spela in", m),
        }
    }

    pub(super) fn rec_mark_dialog(&mut self) {
        if self.rec.active.is_some() {
            self.rec.mark = Some(String::new());
        }
    }

    /// Anropas när avläsningen av gränssnitten (varje sekund) är klar.
    pub(super) fn rec_status(&mut self) {
        let Some(a) = &mut self.rec.active else { return };
        let secs = a.status_at.map_or(0.0, |t| t.elapsed().as_secs_f32());
        a.status_at = Some(Instant::now());
        a.rec.status(&a.built, &self.status, secs);
    }

    /// Håller inspelningen igång: tar emot och beställer fulla avläsningar och
    /// skriver det som ändrats.
    pub(super) fn rec_tick(&mut self, ctx: &egui::Context) {
        self.rec_load_poll(ctx);
        let Some(a) = &mut self.rec.active else { return };
        if self.path.as_ref() != Some(&a.lab) {
            let _ = self.rec_stop("Ritningen byttes");
            self.toast(tr("Inspelningen stoppades när ritningen byttes."));
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        if let Some(built) = &self.applied
            && *built != a.built
        {
            a.built = built.clone();
        }
        let mut result = Ok(());
        let running = self.running.as_ref().map(|r| r.build);
        if running.is_some() != a.running {
            a.running = running.is_some();
            let text = match running {
                Some(true) => "Bygget startade",
                Some(false) => "Rivningen startade",
                None if self.applied.is_some() => "Bygget är klart",
                None => "Nätet är rivet",
            };
            let t = a.t();
            result = a.rec.note(t, NoteKind::Build, text);
            a.read_at = None;
        }
        match a.rx.as_ref().map(Receiver::try_recv) {
            Some(Ok(state)) => {
                a.rec.full_reading(state);
                a.rx = None;
                a.took = a.read_at.map_or(Duration::ZERO, |t| t.elapsed());
            }
            Some(Err(TryRecvError::Disconnected)) => a.rx = None,
            _ => {}
        }
        let wait = FULL_EVERY.max(a.took * 3);
        if a.rx.is_none() && self.running.is_none() && a.read_at.is_none_or(|t| t.elapsed() >= wait) {
            let names = read_names(&a.built);
            a.read_at = Some(Instant::now());
            if self.applied.is_none() {
                let gone = inspelning::state_from(None, &Default::default(), &names);
                a.rec.full_reading(gone);
            } else if let Some(exec) = self.exec.clone().filter(|e| e.alive()) {
                let built = a.built.clone();
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let (live, net) = crate::snapshot::collect_both(&built, &|argv: &[String]| {
                        let o = exec.run_blocking(argv.to_vec(), Duration::from_secs(10));
                        if o.ok() {
                            Ok(o.stdout)
                        } else {
                            Err(anyhow::anyhow!("{}", o.stderr.trim()))
                        }
                    });
                    let _ = tx.send(inspelning::state_from(net.as_ref(), &live, &names));
                });
                a.rx = Some(rx);
            }
        }
        if a.written_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            a.written_at = Some(Instant::now());
            let t = a.t();
            result = result
                .and_then(|()| a.rec.drawing(t, &self.topo))
                .and_then(|()| a.rec.commit(t));
        }
        let over = a.rec.stopped().map(String::from);
        if let Err(e) = result {
            self.rec.active = None;
            self.message("Spela in", trf(format!("Inspelningen stoppades: {e:#}")));
        } else if let Some(reason) = over {
            self.rec.active = None;
            self.message("Spela in", reason);
        }
    }

    /// Raden i verktygsfältet: knappen Spela in, eller att inspelning pågår.
    pub(super) fn rec_chip(&mut self, ui: &mut egui::Ui) {
        let Some(a) = &self.rec.active else {
            if self.applied.is_some()
                && self.backend != Backend::DryRun
                && ui
                    .button(tr("Spela in"))
                    .on_hover_text(tr("Spela in vad som händer i det byggda nätet"))
                    .clicked()
            {
                self.rec_start_clicked();
            }
            return;
        };
        let time = inspelning::clock(a.t());
        ui.separator();
        let red = Color32::from_rgb(230, 70, 70);
        let (dot, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
        ui.painter().circle_filled(dot.center(), 5.5, red);
        ui.label(
            RichText::new(trf(format!("Spelar in {time}")))
                .color(red)
                .strong(),
        );
        if ui.button(tr("Stoppa")).clicked() {
            self.rec_stop_clicked();
        }
        if ui
            .button(tr("Bokmärke"))
            .on_hover_text(tr("Märk ut den här stunden med en egen text"))
            .clicked()
        {
            self.rec_mark_dialog();
        }
    }

    // ------------------------------------------------------------ listan

    pub(super) fn open_recordings(&mut self) {
        self.rec.list_open = true;
        self.rec.status = self.path.is_none().then(|| tr(UNSAVED).to_string());
        self.rec_refresh();
    }

    fn rec_refresh(&mut self) {
        self.rec.rows.clear();
        let Some(path) = &self.path else { return };
        match inspelning::list(path) {
            Ok((rows, bad)) => {
                self.rec.rows = rows;
                if !bad.is_empty() {
                    self.rec.status = Some(trf(format!("Gick inte att läsa: {}", bad.join("; "))));
                }
            }
            Err(e) => self.rec.status = Some(format!("{e:#}")),
        }
    }

    /// Läser in en inspelning på en tråd och går sedan till uppspelningen.
    pub(super) fn play(&mut self, name: &str) {
        if self.rec.active.is_some() {
            self.rec.status = Some(tr("Stoppa inspelningen först.").into());
            return;
        }
        if self.running.is_some() || self.tx.busy() || self.script_job.is_some() || self.ai_waiting() {
            self.rec.status = Some(tr("Vänta tills den pågående åtgärden är klar.").into());
            return;
        }
        if self.acad.win.exam_active() {
            self.rec.status = Some(tr("Avsluta eller avbryt provet först.").into());
            return;
        }
        let Some(lab) = &self.path else { return };
        match inspelning::path_of(lab, name) {
            Ok(path) => {
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let _ = tx.send(Recording::load(&path).map_err(|e| format!("{e:#}")));
                });
                self.rec.status = Some(tr("Läser inspelningen…").into());
                self.rec.loading = Some((name.to_string(), rx));
            }
            Err(e) => self.rec.status = Some(format!("{e:#}")),
        }
    }

    fn rec_load_poll(&mut self, ctx: &egui::Context) {
        let Some((name, rx)) = &self.rec.loading else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(rec)) => {
                let name = name.clone();
                self.rec.loading = None;
                self.enter_playback(name, rec);
                ctx.request_repaint();
            }
            Ok(Err(e)) => {
                self.rec.loading = None;
                self.rec.status = Some(e);
            }
            Err(TryRecvError::Disconnected) => self.rec.loading = None,
            Err(TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
        }
    }

    pub(super) fn enter_playback(&mut self, name: String, rec: Recording) {
        let mut canvas = CanvasState {
            read_only: true,
            theme: self.canvas.theme,
            ..Default::default()
        };
        canvas.show_labels = self.canvas.show_labels;
        self.rec.list_open = false;
        self.rec.status = rec.problem.clone();
        self.rec.play = Some(Box::new(Playback {
            rec: Arc::new(rec),
            name,
            t: 0.0,
            playing: false,
            speed: 1.0,
            cursor: Cursor::default(),
            topo: Topology::default(),
            topo_nr: None,
            canvas,
            fit: true,
            rect: egui::Rect::NOTHING,
        }));
    }

    pub(super) fn leave_playback(&mut self) {
        self.rec.play = None;
        self.rec.status = None;
    }

    pub(super) fn rec_windows(&mut self, ctx: &egui::Context) {
        if let Some(text) = &mut self.rec.mark {
            let mut done = None;
            egui::Window::new(tr("Bokmärke"))
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    let r = ui.add(
                        egui::TextEdit::singleline(text)
                            .char_limit(inspelning::MAX_MARK)
                            .hint_text(tr("Vad hände här?"))
                            .desired_width(280.0),
                    );
                    r.request_focus();
                    let enter = ui.input(|i| i.key_pressed(Key::Enter));
                    ui.horizontal(|ui| {
                        if ui.button(tr("Sätt bokmärke")).clicked() || enter {
                            done = Some(true);
                        }
                        if ui.button(tr("Avbryt")).clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                            done = Some(false);
                        }
                    });
                });
            if let Some(keep) = done {
                let text = self.rec.mark.take().unwrap_or_default();
                if keep && let Some(a) = &mut self.rec.active {
                    let t = a.t();
                    let text = if text.trim().is_empty() {
                        "Bokmärke"
                    } else {
                        &text
                    };
                    if let Err(e) = a.rec.note(t, NoteKind::Mark, text) {
                        self.toast(format!("{e:#}"));
                    }
                }
            }
        }
        if !self.rec.list_open {
            return;
        }
        let mut open = true;
        let (mut play, mut delete) = (None, None);
        egui::Window::new(tr("Inspelningar"))
            .open(&mut open)
            .default_width(420.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(tr(
                    "Tryck på Spela in när nätet är byggt. Här spelar du upp det som hände.",
                ));
                ui.add_space(6.0);
                if self.rec.rows.is_empty() {
                    ui.weak(tr("Inga inspelningar än."));
                }
                egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    egui::Grid::new("inspelningar").striped(true).show(ui, |ui| {
                        for r in self.rec.rows.iter().rev() {
                            ui.label(crate::journal::fmt_time(r.start));
                            ui.label(inspelning::clock(r.seconds * 1000));
                            ui.weak(format!("{} kB", r.bytes.div_ceil(1000)));
                            if ui
                                .add_enabled(self.rec.loading.is_none(), egui::Button::new(tr("Spela upp")))
                                .clicked()
                            {
                                play = Some(r.name.clone());
                            }
                            if ui.button(tr("Ta bort")).clicked() {
                                delete = Some(r.name.clone());
                            }
                            ui.end_row();
                        }
                    });
                });
                if let Some(s) = &self.rec.status {
                    ui.add_space(6.0);
                    ui.label(trl(s));
                }
            });
        self.rec.list_open = open;
        if let Some(name) = play {
            self.play(&name);
        }
        if let Some(name) = delete
            && let Some(path) = &self.path
        {
            if let Err(e) = inspelning::delete(path, &name) {
                self.rec.status = Some(format!("{e:#}"));
            }
            self.rec_refresh();
        }
    }

    // ------------------------------------------------------------ AI

    pub(super) fn recording_request(&mut self, p: Pending) {
        match p.request.clone() {
            Request::RecordingStart => {
                let (ok, m) = match self.rec_start() {
                    Ok(m) => (true, m),
                    Err(m) => (false, m),
                };
                p.reply(answer(ok, m, serde_json::Value::Null));
            }
            Request::RecordingStop => {
                let (ok, m) = match self.rec_stop("Stoppad") {
                    Ok(m) => (true, m),
                    Err(m) => (false, m),
                };
                p.reply(answer(ok, m, serde_json::Value::Null));
            }
            Request::RecordingList => {
                let r = match &self.path {
                    None => answer(false, tr(UNSAVED), serde_json::Value::Null),
                    Some(path) => crate::control::recording_list(path),
                };
                p.reply(r);
            }
            Request::RecordingShow { name, time } => match self.path.clone() {
                None => p.reply(answer(false, tr(UNSAVED), serde_json::Value::Null)),
                // Filen kan vara stor, så den läses på en tråd.
                Some(path) => {
                    std::thread::spawn(move || {
                        let r = crate::control::recording_show(&path, &name, time);
                        p.reply(r);
                    });
                }
            },
            _ => p.reply(answer(false, tr("Okänd förfrågan."), serde_json::Value::Null)),
        }
    }
}

// ---------------------------------------------------------------- uppspelningen

/// Färgen på en händelses märke på tidslinjen.
fn color(k: EventKind) -> Color32 {
    match k {
        EventKind::LinkDown | EventKind::DeviceDown | EventKind::NeighborLost => {
            Color32::from_rgb(230, 75, 75)
        }
        EventKind::LinkUp | EventKind::DeviceUp | EventKind::NeighborBack => Color32::from_rgb(80, 200, 110),
        EventKind::Route | EventKind::Service => Color32::from_rgb(245, 200, 50),
        EventKind::Alarm => Color32::from_rgb(240, 130, 40),
        EventKind::Build | EventKind::Drawing => Color32::from_rgb(90, 160, 240),
        EventKind::Mark => Color32::from_rgb(200, 120, 255),
    }
}

/// Raden om en händelse.
fn line(e: &Event) -> String {
    let text = match e.kind {
        EventKind::Mark => trf(format!("Bokmärke: {}", e.text)),
        _ => trl(&e.text).into_owned(),
    };
    format!("{}  {text}", inspelning::clock(e.t))
}

/// Gränssnittens läge i ritytans form.
fn status_map(t: &Topology, s: &State) -> StatusMap {
    let mut m = StatusMap::new();
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let (Some(n), Some(p)) = (t.node(ep.node), t.placement(ep, peer)) else {
                continue;
            };
            let up = match inspelning::iface_up(s, &n.name, &ep.iface.name) {
                Some(up) => up,
                None if inspelning::device_down(s, &n.name) => false,
                None => continue,
            };
            m.insert(
                (p.ns, p.ifname),
                IfStatus {
                    operstate: if up { "UP" } else { "DOWN" }.into(),
                    admin_up: up,
                    ..Default::default()
                },
            );
        }
    }
    m
}

/// Trafiken på en kabel i byte/s: den största av ändarnas riktningar.
fn link_rate(t: &Topology, s: &State, l: &crate::model::Link) -> u64 {
    [&l.a, &l.b]
        .into_iter()
        .filter_map(|ep| {
            let n = t.node(ep.node)?;
            let (rx, tx) = inspelning::rate(s, &n.name, &ep.iface.name);
            Some(rx.max(tx))
        })
        .max()
        .unwrap_or(0)
}

/// Det markerade som det var vid den valda tiden.
fn details(ui: &mut egui::Ui, play: &Playback) {
    let s = &play.cursor.state;
    let node = match play.canvas.selection {
        Selection::Node(id) => play.topo.node(id),
        Selection::Link(id) => {
            let Some(l) = play.topo.link(id) else { return };
            ui.heading(tr("Kabel"));
            for ep in [&l.a, &l.b] {
                let Some(n) = play.topo.node(ep.node) else {
                    continue;
                };
                let state = match inspelning::iface_up(s, &n.name, &ep.iface.name) {
                    Some(true) => tr("uppe"),
                    Some(false) => tr("nere"),
                    None => tr("okänt"),
                };
                let (rx, tx) = inspelning::rate(s, &n.name, &ep.iface.name);
                ui.strong(format!("{} {}: {state}", n.name, ep.iface.name));
                traffic(ui, play, &n.name, &ep.iface.name, (rx, tx));
            }
            return;
        }
        Selection::None => None,
    };
    let Some(n) = node else {
        ui.weak(tr("Klicka på en enhet för att se hur den såg ut då."));
        return;
    };
    ui.heading(&n.name);
    if inspelning::device_down(s, &n.name) {
        ui.colored_label(color(EventKind::DeviceDown), tr("Enheten var nere."));
    }
    let prefix = format!("if\t{}\t", n.name);
    let ifaces: Vec<&str> = s
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .map(|(k, _)| &k[prefix.len()..])
        .collect();
    if !ifaces.is_empty() {
        ui.add_space(6.0);
        ui.strong(tr("Gränssnitt"));
        for i in &ifaces {
            let up = inspelning::iface_up(s, &n.name, i) == Some(true);
            let ad = format!("ad\t{}\t{i}\t", n.name);
            let addrs: Vec<&str> = s
                .range(ad.clone()..)
                .take_while(|(k, _)| k.starts_with(&ad))
                .map(|(k, _)| &k[ad.len()..])
                .collect();
            ui.label(format!(
                "{i}: {} {}",
                if up { tr("uppe") } else { tr("nere") },
                addrs.join(" ")
            ));
            let now = inspelning::rate(s, &n.name, i);
            if now != (0, 0) {
                traffic(ui, play, &n.name, i, now);
            }
        }
    }
    let peers = inspelning::peers_of(s, &n.name);
    if !peers.is_empty() {
        ui.add_space(6.0);
        ui.strong(tr("Grannar"));
        for (proto, who, up, state) in peers {
            let text = format!("{proto} {who} {state}");
            if up {
                ui.label(text);
            } else {
                ui.colored_label(color(EventKind::NeighborLost), text);
            }
        }
    }
    let routes = inspelning::routes(s, &n.name);
    if !routes.is_empty() {
        ui.add_space(6.0);
        ui.strong(tr("Rutter"));
        for r in routes {
            let via = if r.via.is_empty() {
                String::new()
            } else {
                trf(format!(" via {}", r.via))
            };
            ui.label(format!("{}{via} ({}, {})", r.dst, r.dev, trl(&r.source)));
        }
    }
    let arp = inspelning::arp_of(s, &n.name);
    if !arp.is_empty() {
        ui.add_space(6.0);
        egui::CollapsingHeader::new(trf(format!("ARP-tabell ({})", arp.len())))
            .id_salt("insp_arp")
            .show(ui, |ui| {
                for (a, mac) in arp {
                    ui.label(format!("{a} {mac}"));
                }
            });
    }
}

/// Trafiken den senaste minuten före den valda tiden.
fn traffic(ui: &mut egui::Ui, play: &Playback, node: &str, iface: &str, now: (u64, u64)) {
    let t = play.t as u64;
    let (rx, tx) = play.rec.traffic(node, iface, t.saturating_sub(59_000), t, 1000);
    // Siffrorna står ovanför: i diagrammet krockar de med förklaringen.
    ui.weak(format!(
        "{} / {}",
        crate::gui::graphs::format_rate(now.0 as f32),
        crate::gui::graphs::format_rate(now.1 as f32)
    ));
    crate::gui::graphs::TrafficGraph::new(&rx, &tx)
        .window(60)
        .size(egui::vec2(ui.available_width().min(300.0), 80.0))
        .show(ui);
}

/// Tidslinjen med märken. Ger tiden när man klickar eller drar.
fn timeline(ui: &mut egui::Ui, play: &Playback) -> Option<f64> {
    let width = ui.available_width();
    let (resp, painter) = ui.allocate_painter(egui::vec2(width, 34.0), Sense::click_and_drag());
    let rect = resp.rect.shrink2(egui::vec2(8.0, 0.0));
    let total = play.rec.duration.max(1) as f32;
    let x = |t: f32| rect.left() + t / total * rect.width();
    let y = rect.center().y;
    let weak = ui.visuals().weak_text_color();
    painter.line_segment(
        [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
        egui::Stroke::new(3.0, weak),
    );
    let mut last = (f32::MIN, EventKind::Route);
    for e in &play.rec.events {
        let at = x(e.t as f32);
        if (at.round(), e.kind) == last {
            continue;
        }
        last = (at.round(), e.kind);
        if e.kind == EventKind::Mark {
            let top = egui::pos2(at, rect.top() + 2.0);
            painter.add(egui::Shape::convex_polygon(
                vec![
                    top + egui::vec2(-5.0, 0.0),
                    top + egui::vec2(5.0, 0.0),
                    top + egui::vec2(0.0, 9.0),
                ],
                color(e.kind),
                egui::Stroke::NONE,
            ));
        } else {
            painter.line_segment(
                [egui::pos2(at, y - 9.0), egui::pos2(at, y + 9.0)],
                egui::Stroke::new(2.0, color(e.kind)),
            );
        }
    }
    let head = x(play.t as f32);
    painter.line_segment(
        [egui::pos2(head, rect.top()), egui::pos2(head, rect.bottom())],
        egui::Stroke::new(2.0, ui.visuals().strong_text_color()),
    );
    painter.circle_filled(egui::pos2(head, y), 6.0, ui.visuals().strong_text_color());
    let time_at = |px: f32| ((px - rect.left()) / rect.width()).clamp(0.0, 1.0) as f64 * total as f64;
    let picked = resp
        .interact_pointer_pos()
        .filter(|_| resp.clicked() || resp.dragged())
        .map(|p| time_at(p.x));
    if let Some(p) = resp.hover_pos() {
        let near: Vec<&Event> = play
            .rec
            .events
            .iter()
            .filter(|e| (x(e.t as f32) - p.x).abs() < 4.0)
            .take(8)
            .collect();
        resp.on_hover_ui_at_pointer(|ui| {
            ui.label(inspelning::clock(time_at(p.x) as u64));
            for e in near {
                ui.colored_label(color(e.kind), line(e));
            }
        });
    }
    picked
}

impl App {
    /// Hela fönstret i uppspelningsläget.
    pub(super) fn playback_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let Some(mut play) = self.rec.play.take() else {
            return;
        };
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(trf(format!(
            "Nätlabb – uppspelning av {}",
            play.name
        ))));
        self.last_title.clear();
        if play.playing {
            let dt = ctx.input(|i| i.stable_dt).min(0.5) as f64;
            let t = play.t + dt * 1000.0 * play.speed;
            play.seek(t);
            play.playing = t < play.rec.duration as f64;
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        let mut leave = false;
        let mut jump = None;
        ctx.input_mut(|i| {
            if i.consume_key(Modifiers::NONE, Key::Space) {
                play.playing = !play.playing;
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowRight) {
                jump = play.rec.next_event(play.t as u64).map(|t| t as f64);
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowLeft) {
                jump = play.rec.previous_event(play.t as u64).map(|t| t as f64);
            }
            leave |= i.consume_key(Modifiers::NONE, Key::Escape);
        });

        let amber = Color32::from_rgb(120, 80, 10);
        let panel = egui::Frame::side_top_panel(ui.style());
        egui::Panel::top("insp_banner")
            .frame(panel.fill(amber).inner_margin(egui::Margin::symmetric(12, 8)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(tr("UPPSPELNING"))
                            .color(Color32::WHITE)
                            .strong()
                            .size(16.0),
                    );
                    ui.label(
                        RichText::new(tr("Du tittar på en inspelning. Inget kan ändras eller byggas."))
                            .color(Color32::WHITE),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        leave |= ui.button(tr("Lämna uppspelningen")).clicked();
                        ui.label(
                            RichText::new(crate::journal::fmt_time(play.rec.header.start))
                                .color(Color32::WHITE),
                        );
                    });
                });
            });
        egui::Panel::bottom("insp_tid")
            .frame(panel.inner_margin(egui::Margin::symmetric(12, 8)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let end = play.rec.duration as f64;
                    if ui
                        .button(if play.playing { tr("Pausa") } else { tr("Spela") })
                        .on_hover_text(tr("Mellanslag"))
                        .clicked()
                    {
                        if !play.playing && play.t >= end {
                            play.t = 0.0;
                        }
                        play.playing = !play.playing;
                    }
                    for s in SPEEDS {
                        if ui.selectable_label(play.speed == s, format!("{s}x")).clicked() {
                            play.speed = s;
                        }
                    }
                    ui.separator();
                    if ui.button(tr("Föregående händelse")).clicked() {
                        jump = play.rec.previous_event(play.t as u64).map(|t| t as f64);
                    }
                    if ui.button(tr("Nästa händelse")).clicked() {
                        jump = play.rec.next_event(play.t as u64).map(|t| t as f64);
                    }
                    ui.separator();
                    ui.monospace(format!(
                        "{} / {}",
                        inspelning::clock(play.t as u64),
                        inspelning::clock(play.rec.duration)
                    ));
                });
                if let Some(t) = timeline(ui, &play) {
                    jump = Some(t);
                    play.playing = false;
                }
                if let Some(s) = &self.rec.status {
                    ui.colored_label(color(EventKind::Alarm), trl(s));
                }
                ui.separator();
                ui.columns(2, |c| {
                    c[0].strong(tr("Ändrades vid den valda tiden"));
                    let (at, latest) = play.rec.latest_events(play.t as u64);
                    egui::ScrollArea::vertical()
                        .id_salt("insp_nu")
                        .min_scrolled_height(110.0)
                        .max_height(110.0)
                        .show(&mut c[0], |ui| {
                            if latest.is_empty() {
                                ui.weak(tr("Inget har hänt än."));
                            }
                            for e in latest {
                                ui.colored_label(color(e.kind), line(e));
                            }
                        });
                    c[1].strong(tr("Alla händelser"));
                    let n = play.rec.events.len();
                    egui::ScrollArea::vertical()
                        .id_salt("insp_alla")
                        .min_scrolled_height(110.0)
                        .max_height(110.0)
                        .show_rows(&mut c[1], 18.0, n, |ui, rows| {
                            for e in &play.rec.events[rows] {
                                if ui.selectable_label(e.t == at, line(e)).clicked() {
                                    jump = Some(e.t as f64);
                                }
                            }
                        });
                });
            });
        if let Some(t) = jump {
            play.seek(t);
        }

        // Läget och ritningen vid den valda tiden.
        let t = play.t as u64;
        let (nr, topo) = play.rec.topology_at(t);
        if play.topo_nr != Some(nr) {
            play.topo_nr = Some(nr);
            play.topo = (*topo).clone();
        }
        play.rec.seek(&mut play.cursor, t);

        egui::Panel::right("insp_enhet")
            .resizable(true)
            .frame(panel.inner_margin(egui::Margin::symmetric(14, 8)))
            .default_size(320.0)
            .min_size(270.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| details(ui, &play));
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new())
            .show(ui, |ui| {
                let rect = ui.available_rect_before_wrap();
                if std::mem::take(&mut play.fit) {
                    canvas::zoom_to_fit(&mut play.canvas, &play.topo, rect);
                } else if rect != play.rect {
                    canvas::resize(&mut play.canvas, &play.topo, play.rect, rect);
                }
                play.rect = rect;
                let s = &play.cursor.state;
                let status = status_map(&play.topo, s);
                let mut activity = HashMap::new();
                play.canvas.link_notes.clear();
                for l in &play.topo.links {
                    let rate = link_rate(&play.topo, s, l);
                    if rate > 500 {
                        let a = ((rate as f32).log10() - 2.0) / 5.0;
                        activity.insert(l.id, a.clamp(0.15, 1.0));
                        play.canvas
                            .link_notes
                            .insert(l.id, crate::gui::graphs::format_rate(rate as f32));
                    }
                }
                let down: Vec<Problem> = play
                    .topo
                    .nodes
                    .iter()
                    .filter(|n| inspelning::device_down(s, &n.name))
                    .map(|n| Problem {
                        severity: crate::validate::Severity::Error,
                        node: Some(n.id),
                        link: None,
                        message: "Enheten var nere.".into(),
                    })
                    .collect();
                let (at, latest) = play.rec.latest_events(t);
                let marked: Vec<NodeId> = play
                    .topo
                    .nodes
                    .iter()
                    .filter(|n| t - at < 3000 && latest.iter().any(|e| e.device == n.name))
                    .map(|n| n.id)
                    .collect();
                let live = LiveView {
                    applied: true,
                    status: &status,
                    stp: &Default::default(),
                    activity: &activity,
                    problems: &down,
                    running_vms: &Default::default(),
                    azure: &Default::default(),
                    trace: None,
                    dhcp_servers: &Default::default(),
                    flow: None,
                    groups: &[],
                    marked: &marked,
                };
                // Ritytan får en egen kopia; dess åtgärder kastas.
                let _ = canvas::show(ui, &mut play.topo, &mut play.canvas, &live);
                ui.painter()
                    .rect_stroke(rect, 0, egui::Stroke::new(3.0, amber), egui::StrokeKind::Inside);
            });
        if leave {
            self.leave_playback();
        } else {
            self.rec.play = Some(play);
        }
    }
}
