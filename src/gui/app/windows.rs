//! Fristående fönster som drivs av appen men har eget tillstånd: Paketflöde (animering och
//! observerad ping) och Nätlabb Academy (övningar och felsökningsuppdrag).
//!
//! Fönstren i `packetflow_win`/`academy_win` ändrar aldrig appens tillstånd själva. De returnerar
//! en åtgärd och den här modulen utför den: läser av nätet på en tråd, kör fångster och ping som
//! root via exekutorn, och svarar fönstret. Bekräftelsedialogerna ligger i `dialogs.rs`.
//! Nya fristående fönster läggs till här: tillståndsstruktur, en `xxx_windows(ctx)`-metod och ett
//! anrop i fönsterblocket i slutet av `ui()` i `mod.rs`.

use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::academy;
use crate::gui::academy_win::{AcademyAction, AcademyWindow, FREE};
use crate::gui::packetflow_win::{FlowCursor, PacketFlowAction, PacketFlowWindow};
use crate::inspect::LiveState;
use crate::packetflow::{self, Flow, LinkCapture, Location};
use crate::pathtrace;

// ---------------------------------------------------------------------------
// Paketflöde

#[derive(Default)]
pub(super) struct PacketFlowState {
    pub win: PacketFlowWindow,
    /// Paketet som ritytan ritar just nu.
    pub cursor: Option<FlowCursor>,
    rx: Option<Receiver<Result<Flow, String>>>,
}

impl PacketFlowState {
    /// Ritningen har bytts ut: släpp det gamla flödet, felet och paketet på ritytan.
    pub(super) fn reset(&mut self) {
        self.win.reset_flow();
        self.cursor = None;
        self.rx = None;
    }
}

/// Hur länge varje fångst får pågå under en observerad ping.
const OBSERVE_CAPTURE: Duration = Duration::from_secs(4);

/// `[ip netns exec NS] ARGV...`
fn in_ns(ns: Option<String>, argv: Vec<String>) -> Vec<String> {
    let mut full: Vec<String> = Vec::new();
    if let Some(ns) = ns {
        full.extend(["ip", "netns", "exec"].map(String::from));
        full.push(ns);
    }
    full.extend(argv);
    full
}

/// Fångstkommandot för en länk under en observerad ping.
fn observe_capture_argv(ns: Option<String>, iface: &str, mpls: bool) -> Vec<String> {
    let tcpdump = "tcpdump -e -n -tt -v -l -c 50 -i"
        .split(' ')
        .map(String::from)
        .chain([iface.to_string()])
        .chain(["icmp", "or", "arp"].map(String::from))
        // `mpls` sist: orden efter det skulle räknas innanför etiketten.
        .chain(
            mpls.then_some(["or", "mpls"])
                .into_iter()
                .flatten()
                .map(String::from),
        )
        .collect();
    in_ns(ns, tcpdump)
}

fn observe_ping_argv(ns: Option<String>, to_ip: &str) -> Vec<String> {
    in_ns(
        ns,
        ["ping", "-c", "1", tr("-W"), "2", to_ip]
            .map(String::from)
            .to_vec(),
    )
}

/// En riktig ping med fångster på kablarna längs den simulerade vägen. `topo` är det byggda nätet.
fn observe_blocking(topo: &Topology, from: NodeId, to: &str, exec: &Executor) -> Result<Flow, String> {
    let sim = packetflow::simulate_ping(topo, from, to, None).map_err(|e| format!("{e:#}"))?;
    let mut links: Vec<LinkId> = Vec::new();
    for s in &sim.steps {
        if let Location::Link { link, .. } = s.at
            && !links.contains(&link)
        {
            links.push(link);
        }
    }
    if links.is_empty() {
        return Err(tr("Vägen innehåller ingen kabel att fånga på.").into());
    }
    let (to_ip, _) = pathtrace::resolve_target(topo, to).map_err(|e| format!("{e:#}"))?;
    let mut caps = Vec::new();
    for l in links {
        let Some(p) = capture::point(topo, l, None) else {
            continue;
        };
        let argv = observe_capture_argv(p.ns, &p.iface, crate::mpls::used(topo));
        let e = exec.clone();
        caps.push((
            l,
            std::thread::spawn(move || e.run_blocking(argv, OBSERVE_CAPTURE)),
        ));
    }
    // Låt tcpdump hinna starta innan pingen går.
    std::thread::sleep(Duration::from_millis(900));
    let ping = exec.run_blocking(
        observe_ping_argv(topo.node_ns(from), &to_ip),
        Duration::from_secs(6),
    );
    let captures: Vec<LinkCapture> = caps
        .into_iter()
        .map(|(link, h)| LinkCapture {
            link,
            text: h.join().map(|o| o.stdout).unwrap_or_default(),
        })
        .collect();
    let mut flow = packetflow::observed_from_capture(topo, from, &to_ip, &captures);
    if !ping.ok() && flow.steps.is_empty() {
        return Err(tr("Pingen fick inget svar och fångsterna såg ingen trafik.").into());
    }
    flow.summary = flow.summary.trim().to_string();
    Ok(flow)
}

impl App {
    /// Öppnar Paketflöde med en avsändare vald (högerklick på enhet).
    pub(super) fn open_flow_from(&mut self, from: NodeId) {
        self.pf.win.open_with(Some(from), "");
    }

    pub(super) fn packetflow_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.pf.rx
            && let Ok(r) = rx.try_recv()
        {
            self.pf.rx = None;
            match r {
                Ok(f) => self.pf.win.set_flow(f),
                Err(e) => self.pf.win.set_error(e),
            }
        }
        if self.pf.rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        match self.pf.win.ui(ctx, &self.topo) {
            Some(PacketFlowAction::Simulate { from, to, live }) => self.start_flow_simulate(from, to, live),
            Some(PacketFlowAction::Observe { from, to }) => self.start_flow_observe(from, to),
            Some(PacketFlowAction::Highlight(c)) => self.pf.cursor = c,
            None => {}
        }
    }

    pub(super) fn start_flow_simulate(&mut self, from: NodeId, to: String, live: bool) {
        let topo = self.topo.clone();
        let applied = self.applied.clone();
        let exec = self.live_exec();
        let (tx, rx) = channel();
        self.pf.rx = Some(rx);
        std::thread::spawn(move || {
            let st = if live {
                ai_feat::live_state(&topo, applied.as_ref(), exec.as_ref())
            } else {
                None
            };
            let r = packetflow::simulate_ping(&topo, from, &to, st.as_ref()).map_err(|e| format!("{e:#}"));
            let _ = tx.send(r);
        });
    }

    fn start_flow_observe(&mut self, from: NodeId, to: String) {
        let built = self
            .applied
            .as_ref()
            .filter(|a| direct::same_net(a, &self.topo))
            .cloned();
        let (Some(applied), Some(exec)) = (built, self.live_exec()) else {
            self.pf.win.set_error(
                tr(
                    "Den observerade pingen kräver att nätet är byggt och att du är ansluten. \
                 Bygg nätet (F5) och försök igen.",
                )
                .into(),
            );
            return;
        };
        let (tx, rx) = channel();
        self.pf.rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(observe_blocking(&applied, from, &to, &exec));
        });
    }
}

// ---------------------------------------------------------------------------
// Academy

/// Det som väntar på användarens bekräftelse (se `dialogs.rs`).
// En fråga i taget, så storleken spelar ingen roll.
#[allow(clippy::large_enum_variant)]
pub(super) enum AcademyAsk {
    /// Ersätt ritningen med lektionens eller uppdragets nät.
    Replace(Topology),
    /// Visa och tillämpa lösningen (lektion, uppgift).
    Solution(String, String),
}

/// Ritningen, resultaten och om det byggda nätet var inaktuellt.
type Collected = Receiver<(Topology, crate::klassrum::Evidence, bool)>;

#[derive(Default)]
pub(super) struct AcademyState {
    pub win: AcademyWindow,
    /// Senaste avläsningen av det byggda nätet (efter Kontrollera).
    pub(super) live: Option<LiveState>,
    live_rx: Option<Receiver<Option<LiveState>>>,
    ping_rx: Vec<Receiver<(String, String, bool)>>,
    check_rx: Vec<Receiver<(String, bool)>>,
    /// Väntande prövning av ett uppdrags mål, och om det byggda nätet var inaktuellt.
    probe_rx: Option<Receiver<(std::collections::BTreeMap<usize, bool>, bool)>>,
    collect_rx: Option<Collected>,
    pub ask: Option<AcademyAsk>,
}

impl App {
    /// Under ett prov är felsökningen, vägspårningen och paketvägen stängda.
    pub(super) fn exam_guard(&mut self) {
        let aids = self.acad.win.aids();
        let mut closed = false;
        if !aids.troubleshoot {
            closed |= std::mem::take(&mut self.tr.win.open);
            self.tr.highlight = None;
        }
        if !aids.packetflow {
            closed |= std::mem::take(&mut self.pf.win.open);
            self.pf.cursor = None;
        }
        if closed {
            self.toast(tr("Hjälpmedlet är avstängt för det här uppdraget."));
        }
    }

    pub(super) fn academy_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.acad.live_rx
            && let Ok(l) = rx.try_recv()
        {
            self.acad.live_rx = None;
            self.acad.live = l;
            self.acad.win.live_ready(&self.prefs.progress);
        }
        if let Some(rx) = &self.acad.probe_rx
            && let Ok((results, stale)) = rx.try_recv()
        {
            self.acad.probe_rx = None;
            self.acad.win.set_probe_results(Some(results), stale);
        }
        if let Some(rx) = &self.acad.collect_rx
            && let Ok((drawing, evidence, stale)) = rx.try_recv()
        {
            self.acad.collect_rx = None;
            self.acad.win.set_evidence(drawing, Some(evidence), stale);
        }
        let mut got = Vec::new();
        self.acad.ping_rx.retain(|rx| match rx.try_recv() {
            Ok(r) => {
                got.push(r);
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => true,
            Err(_) => false,
        });
        for (from, to, ok) in got {
            self.acad.win.set_ping_result(&from, &to, ok);
        }
        let mut checked = Vec::new();
        self.acad.check_rx.retain(|rx| match rx.try_recv() {
            Ok(r) => {
                checked.push(r);
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => true,
            Err(_) => false,
        });
        for (key, ok) in checked {
            self.acad.win.set_check_result(key, ok);
        }
        let waiting = !self.acad.ping_rx.is_empty() || !self.acad.check_rx.is_empty();
        let waiting = waiting || self.acad.collect_rx.is_some();
        if self.acad.live_rx.is_some() || self.acad.probe_rx.is_some() || waiting {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        // Avläsningen gäller bara så länge nätet är byggt.
        if self.applied.is_none() {
            self.acad.live = None;
        }
        let live = self.acad.live.as_ref();
        let kept = self
            .skydd
            .pw
            .is_some()
            .then(|| self.prefs.progress.network.clone());
        let a = self.acad.win.ui(ctx, &self.topo, &mut self.prefs.progress, live);
        // Ett skyddat labb får inte hamna i inställningarna i klartext.
        if let Some(network) = kept {
            self.prefs.progress.network = network;
        }
        match a {
            Some(AcademyAction::LoadLesson(t, _)) => self.academy_replace(t),
            Some(AcademyAction::StartScenario(s)) => self.academy_replace(s.broken),
            Some(AcademyAction::CheckNow) => self.academy_check_now(),
            Some(AcademyAction::RunLivePing { from, to }) => self.academy_ping(from, to),
            Some(AcademyAction::RunLiveCheck(goal)) => self.academy_check(goal),
            Some(AcademyAction::ShowSolution(l, t)) => self.acad.ask = Some(AcademyAsk::Solution(l, t)),
            Some(AcademyAction::StartExam(t)) => self.academy_replace(t),
            Some(AcademyAction::ExamTask(t)) => self.academy_do_replace(t),
            Some(AcademyAction::RestoreDrawing(t)) => self.academy_replace(t),
            Some(AcademyAction::Probe(task)) => self.academy_probe(*task),
            Some(AcademyAction::Collect(drawing)) => self.academy_collect(drawing),
            Some(AcademyAction::ShowDrawing(t)) => self.academy_replace(t),
            None => {}
        }
        // Ett nytt provuppdrag: ingen väg tillbaka till ett annat nät med Ctrl+Z.
        if self.acad.win.take_exam_loaded() {
            self.undo.clear();
            self.redo.clear();
        }
    }

    /// Ersätter ritningen (efter bekräftelse om den är ändrad eller byggd).
    fn academy_replace(&mut self, t: Topology) {
        let built = self.applied.as_ref().is_some_and(|a| !a.nodes.is_empty());
        if self.dirty || built {
            self.acad.ask = Some(AcademyAsk::Replace(t));
        } else {
            self.academy_do_replace(t);
        }
    }

    /// Ersättningen är godkänd, så frågan om det byggda nätet ställs inte en
    /// gång till (ändringen granskas ändå innan den byggs). Den gamla ritningen
    /// blir ett ångra-steg.
    pub(super) fn academy_do_replace(&mut self, t: Topology) {
        if !self.topo.nodes.is_empty() {
            self.keep_undo = Some(self.topo.clone());
        }
        self.do_replace(t, None);
    }

    /// Användaren sade nej till att ersätta ritningen.
    pub(super) fn academy_cancel_replace(&mut self) {
        self.keep_undo = None;
        self.acad.win.cancel_load();
    }

    /// Lösningen på uppgiften som ett enda ångra-steg.
    pub(super) fn academy_apply_solution(&mut self, lesson: &str, task: &str) {
        let mut t = self.topo.clone();
        let done = if lesson == FREE {
            match self.acad.win.scenario() {
                Some(s) => {
                    t = s.base.clone();
                    true
                }
                None => false,
            }
        } else {
            self.acad
                .win
                .course_list()
                .iter()
                .flat_map(|c| &c.lessons)
                .filter(|l| l.id == lesson)
                .flat_map(|l| &l.tasks)
                .find(|x| x.id == task)
                .is_some_and(|x| academy::apply_solution(&mut t, x))
        };
        if !done {
            self.toast(tr("Den här uppgiften har ingen lösning att tillämpa."));
            return;
        }
        if t != self.topo {
            self.topo = t;
            // Ett eget ångra-steg, och inga automatiska adresser på lösningen.
            self.last_edit = None;
            self.feat.from_ai = true;
        }
    }

    fn academy_check_now(&mut self) {
        let topo = self.topo.clone();
        let applied = self.applied.clone();
        let exec = self.live_exec();
        let (tx, rx) = channel();
        self.acad.live_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(ai_feat::live_state(&topo, applied.as_ref(), exec.as_ref()));
        });
    }

    /// Prövar målen i det byggda nätet (bara läsande kommandon, se `uppdrag::probe`).
    fn academy_probe(&mut self, task: crate::uppdrag::Task) {
        let (Some(applied), Some(exec)) = (self.applied.clone(), self.live_exec()) else {
            self.acad.win.set_probe_results(None, false);
            return;
        };
        let stale = applied != self.topo;
        let (tx, rx) = channel();
        self.acad.probe_rx = Some(rx);
        std::thread::spawn(move || {
            let results = crate::uppdrag::probes(&applied, &task)
                .into_iter()
                .map(|(i, p)| {
                    let out = exec.run_blocking(p.argv.clone(), Duration::from_secs(10));
                    (i, p.passed(out.ok().then_some(out.stdout.as_str())))
                })
                .collect();
            let _ = tx.send((results, stale));
        });
    }

    /// Prövar det allmänna urvalet i det byggda nätet för en inlämning.
    fn academy_collect(&mut self, drawing: Topology) {
        let (Some(applied), Some(exec)) = (self.applied.clone(), self.live_exec()) else {
            self.acad.win.set_evidence(drawing, None, false);
            return;
        };
        let stale = applied != self.topo;
        let (tx, rx) = channel();
        self.acad.collect_rx = Some(rx);
        std::thread::spawn(move || {
            let probes = crate::klassrum::probe_set(&applied);
            let evidence = crate::klassrum::collect(&probes, &|argv| {
                let out = exec.run_blocking(argv.to_vec(), Duration::from_secs(10));
                out.ok().then_some(out.stdout)
            });
            let _ = tx.send((drawing, evidence, stale));
        });
    }

    /// `ping -c 2 -W 1` från `from` till `to` (nodnamn) i det byggda nätet.
    fn academy_check(&mut self, goal: academy::Goal) {
        let (Some(applied), Some(exec)) = (self.applied.clone(), self.live_exec()) else {
            return;
        };
        let (tx, rx) = channel();
        self.acad.check_rx.push(rx);
        std::thread::spawn(move || {
            let ok = academy::live_check(&goal, &applied, &|argv| {
                let out = exec.run_blocking(argv, Duration::from_secs(10));
                out.ok().then_some(out.stdout)
            });
            let _ = tx.send((academy::live_key(&goal), ok));
        });
    }

    fn academy_ping(&mut self, from: String, to: String) {
        let (Some(applied), Some(exec)) = (self.applied.clone(), self.live_exec()) else {
            return;
        };
        let (tx, rx) = channel();
        self.acad.ping_rx.push(rx);
        std::thread::spawn(move || {
            let ok = (|| {
                let node = applied.nodes.iter().find(|n| n.name == from)?;
                let (ip, _) = pathtrace::resolve_target(&applied, &to).ok()?;
                let argv = in_ns(
                    applied.node_ns(node.id),
                    ["ping", "-c", "2", tr("-W"), "1", ip.as_str()]
                        .map(String::from)
                        .to_vec(),
                );
                Some(exec.run_blocking(argv, Duration::from_secs(8)).ok())
            })()
            .unwrap_or(false);
            let _ = tx.send((from, to, ok));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_commands_are_allowed() {
        let cap = observe_capture_argv(Some("pc1".into()), "eth0", true);
        crate::allow::check(&cap).unwrap();
        crate::allow::check(&observe_capture_argv(None, "br0", false)).unwrap();
        crate::allow::check(&observe_ping_argv(Some("pc1".into()), "10.0.0.2")).unwrap();
        crate::allow::check(&observe_ping_argv(None, "10.0.0.2")).unwrap();
        let ping = ["ping", "-c", "2", "-W", "1", "10.0.0.2"]
            .map(String::from)
            .to_vec();
        crate::allow::check(&in_ns(Some("pc1".into()), ping)).unwrap();
    }
}
