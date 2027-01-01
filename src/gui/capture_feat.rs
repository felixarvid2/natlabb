//! Paketfångst från ritningen: Wireshark och PCAP-fil. Textfångsten i fliken Fångst
//! ligger kvar i app.rs; här kommer fångster som går via `capture`.

use crate::deps::Packages;
use crate::i18n::{tr, trf};
use std::os::unix::process::CommandExt;

use super::bottom::CapKind;
use super::*;
use crate::capture;

pub(super) struct PcapDlg {
    link: LinkId,
    node: Option<NodeId>,
    path: String,
    filter: String,
}

#[derive(Default)]
pub(super) struct CapState {
    pub pcap: Option<PcapDlg>,
    pub need_wireshark: bool,
}

impl App {
    fn capture_point(&mut self, link: LinkId, node: Option<NodeId>) -> Option<capture::Point> {
        if self.applied.is_none() {
            self.message(
                tr("Nätet är inte byggt"),
                tr("Bygg nätet först (Bygg direkt gör det åt dig). Då finns gränssnitten som fångsten läser från."),
            );
            return None;
        }
        // Gränssnitten som de byggdes, medan gästers ändringar är obyggda.
        let t = match (&self.applied, self.samtid_changed().is_empty()) {
            (Some(a), false) => a,
            _ => &self.topo,
        };
        let p = capture::point(t, link, node);
        if p.is_none() {
            self.message(
                tr("Kan inte fånga här"),
                tr("Kabelns ände har inget eget gränssnitt."),
            );
        }
        p
    }

    fn new_capture(
        &mut self,
        kind: CapKind,
        p: &capture::Point,
        link: LinkId,
        node: Option<NodeId>,
        filter: &str,
    ) -> u64 {
        let id = self.bottom.alloc();
        let prefix = match kind {
            CapKind::Wireshark => tr("Wireshark"),
            CapKind::Pcap => tr("PCAP"),
            CapKind::Text => "",
        };
        self.bottom.captures.push(Capture {
            kind,
            label: p.label.clone(),
            point: Some((link, node)),
            fifo: None,
            id,
            title: format!("{prefix}: {}", p.label),
            ns: p.ns.clone(),
            ifname: p.iface.clone(),
            filter: filter.to_string(),
            show_mac: false,
            job: None,
            lines: VecDeque::new(),
        });
        self.bottom.active_capture = Some(id);
        id
    }

    /// Öppnar kabeln i Wireshark. Wireshark körs som användaren och läser från en pipe.
    pub(super) fn open_wireshark(&mut self, link: LinkId, node: Option<NodeId>) {
        self.open_wireshark_filter(link, node, "");
    }

    pub(super) fn open_wireshark_filter(&mut self, link: LinkId, node: Option<NodeId>, filter: &str) {
        if !capture::wireshark_installed() {
            self.cap.need_wireshark = true;
            return;
        }
        let Some(p) = self.capture_point(link, node) else {
            return;
        };
        self.open_wireshark_at(p, link, node, filter);
    }

    fn open_wireshark_at(&mut self, p: capture::Point, link: LinkId, node: Option<NodeId>, filter: &str) {
        if !capture::wireshark_installed() {
            self.cap.need_wireshark = true;
            return;
        }
        if let Err(e) = capture::check_capture_filter(filter) {
            self.message(tr("Ogiltigt filter"), e);
            return;
        }
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        let fifo = capture::fifo_path(&p.label.replace([' ', '(', ')'], "-"));
        if let Err(e) = capture::make_fifo(&fifo) {
            self.message(tr("Kunde inte förbereda Wireshark"), format!("{e:#}"));
            return;
        }
        if self.capture_elsewhere(&capture::tcpdump_fifo_argv(&p, filter, &fifo)) {
            return;
        }
        let id = self.new_capture(CapKind::Wireshark, &p, link, node, filter);
        // Wireshark först (som användaren), så att den hinner öppna pipen; tcpdump skriver sedan.
        let mut argv = capture::wireshark_argv(&fifo, &p.label, "");
        if is_root()
            && let Ok(user) = std::env::var("SUDO_USER")
        {
            let mut pre: Vec<String> = ["sudo", "-u", user.as_str(), tr("-E")].map(String::from).to_vec();
            pre.append(&mut argv);
            argv = pre;
        }
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        if let Err(e) = cmd.spawn() {
            self.message(tr("Wireshark startade inte"), format!("{e}"));
            self.bottom.captures.retain(|c| c.id != id);
            return;
        }
        let job = exec.spawn(capture::tcpdump_fifo_argv(&p, filter, &fifo));
        self.routes.insert(job, Route::Capture(id));
        if let Some(c) = self.bottom.capture_mut(id) {
            c.job = Some(job);
            c.fifo = Some(fifo);
            c.print(trf(format!("Skickar paketen från {} till Wireshark.", p.label)));
            c.print(tr("Stäng Wireshark eller tryck på Stoppa för att sluta fånga."));
        }
        self.bottom.tab = Tab::Capture;
        self.event(trf(format!("Wireshark öppnas för {}.", p.label)));
    }

    /// Wireshark på "kabeln" under en MACsec-port, där allt är krypterat.
    pub(super) fn open_wireshark_cable(&mut self, link: LinkId, node: NodeId) {
        let t = self.applied.as_ref().unwrap_or(&self.topo);
        let Some(p) = capture::cable_point(t, link, node) else {
            self.message(tr("Kan inte fånga här"), tr("Bygg nätet först."));
            return;
        };
        self.open_wireshark_at(p, link, Some(node), "");
    }

    /// Dialogen "Fånga till PCAP-fil".
    pub(super) fn capture_pcap_dialog(&mut self, link: LinkId, node: Option<NodeId>) {
        let Some(p) = self.capture_point(link, node) else {
            return;
        };
        let stamp = chrono_like_stamp();
        let safe: String = p
            .label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let path = lab_dir().join(format!("fangst-{}-{stamp}.pcap", safe.trim_matches('-')));
        self.cap.pcap = Some(PcapDlg {
            link,
            node,
            path: path.display().to_string(),
            filter: String::new(),
        });
    }

    fn start_pcap(&mut self, d: PcapDlg) {
        let Some(p) = self.capture_point(d.link, d.node) else {
            return;
        };
        if let Err(e) = capture::check_capture_filter(&d.filter) {
            self.message(tr("Ogiltigt filter"), e);
            return;
        }
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        let file = PathBuf::from(d.path.trim());
        if self.capture_elsewhere(&capture::tcpdump_pcap_argv(&p, &d.filter, &file, tap_owner())) {
            return;
        }
        if let Some(dir) = file.parent()
            && let Err(e) = std::fs::create_dir_all(dir)
        {
            self.message(tr("Kan inte skriva filen"), format!("{}: {e}", dir.display()));
            return;
        }
        let id = self.new_capture(CapKind::Pcap, &p, d.link, d.node, &d.filter);
        let job = exec.spawn(capture::tcpdump_pcap_argv(&p, &d.filter, &file, tap_owner()));
        self.routes.insert(job, Route::Capture(id));
        if let Some(c) = self.bottom.capture_mut(id) {
            c.job = Some(job);
            c.print(trf(format!("Sparar paketen i {}.", file.display())));
            c.print(tr(
                "Tryck på Stoppa när du har fångat nog. Öppna filen i Wireshark efteråt.",
            ));
        }
        self.bottom.tab = Tab::Capture;
    }

    pub(super) fn capture_windows(&mut self, ctx: &egui::Context) {
        if self.cap.need_wireshark {
            let mut act = None;
            egui::Window::new(tr("Wireshark saknas"))
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(440.0);
                    let apt = Packages::detect() == Packages::Apt;
                    ui.label(if apt {
                        tr("Wireshark är inte installerat. Nätlabb kan installera det åt dig.")
                    } else {
                        tr("Wireshark är inte installerat.")
                    });
                    ui.weak(tr("Fliken Fångst i Nätlabb fungerar utan Wireshark: högerklicka på en kabel och välj Fånga trafik."));
                    ui.horizontal(|ui| {
                        if ui
                            .button(if apt { tr("Installera Wireshark") } else { tr("Så installerar du det") })
                            .clicked()
                        {
                            act = Some(true);
                        }
                        if ui.button(tr("Avbryt")).clicked() {
                            act = Some(false);
                        }
                    });
                });
            match act {
                Some(true) => {
                    self.cap.need_wireshark = false;
                    self.install_deps(vec![capture::WIRESHARK_PACKAGE.to_string()]);
                }
                Some(false) => self.cap.need_wireshark = false,
                None => {}
            }
        }
        if let Some(d) = &mut self.cap.pcap {
            let mut act = None;
            let err = capture::check_capture_filter(&d.filter).err();
            egui::Window::new(tr("Fånga till PCAP-fil"))
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(520.0);
                    ui.label(tr("Spara paketen i en fil som du kan öppna i Wireshark."));
                    ui.add(egui::TextEdit::singleline(&mut d.path).desired_width(480.0));
                    ui.horizontal(|ui| {
                        ui.label(tr("Filter:"));
                        ui.add(
                            egui::TextEdit::singleline(&mut d.filter)
                                .desired_width(300.0)
                                .hint_text(tr("tomt = allt, t.ex. icmp")),
                        );
                    });
                    if let Some(e) = &err {
                        ui.colored_label(
                            Color32::from_rgb(240, 100, 100),
                            trf(format!("Filtret är ogiltigt: {e}")),
                        );
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                err.is_none() && !d.path.trim().is_empty(),
                                egui::Button::new(tr("Starta")),
                            )
                            .clicked()
                        {
                            act = Some(true);
                        }
                        if ui.button(tr("Avbryt")).clicked() {
                            act = Some(false);
                        }
                    });
                });
            match act {
                Some(true) => {
                    if let Some(d) = self.cap.pcap.take() {
                        self.start_pcap(d);
                    }
                }
                Some(false) => self.cap.pcap = None,
                None => {}
            }
        }
    }

    /// En fångst tog slut: städa pipen.
    pub(super) fn capture_ended(&mut self, id: u64) {
        if let Some(c) = self.bottom.capture_mut(id)
            && let Some(f) = c.fifo.take()
        {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// `ÅÅÅÅMMDD-TTMMSS` i UTC, utan extra beroenden.
fn chrono_like_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // Civil från dagar (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
