//! Felsök nätet: fönstret från `troubleshoot_win`, vägspårning på en tråd och
//! markeringen av vägen i ritytan.

use crate::i18n::tr;
use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::gui::troubleshoot_win::{TroubleshootAction, TroubleshootWindow};
use crate::pathtrace::{self, Finding, Trace};

enum Answer {
    Trace(Result<Trace, String>),
    Findings(Vec<Finding>),
}

#[derive(Default)]
pub(super) struct TraceState {
    pub win: TroubleshootWindow,
    /// Vägen som ritas i ritytan.
    pub highlight: Option<Trace>,
    rx: Option<Receiver<Answer>>,
    /// Hjälpfönstret "Så fungerar DHCP i Nätlabb".
    pub dhcp_help: bool,
}

impl App {
    /// Öppnar Felsök-fönstret med en avsändare vald (högerklick på enhet).
    pub(super) fn open_trace_from(&mut self, from: NodeId) {
        self.tr.win.open_with(Some(from), "");
        self.tr.win.open = true;
    }

    pub(super) fn trace_windows(&mut self, ctx: &egui::Context) {
        // Svar från tråden.
        if let Some(rx) = &self.tr.rx
            && let Ok(a) = rx.try_recv()
        {
            self.tr.rx = None;
            match a {
                Answer::Trace(Ok(t)) => self.tr.win.set_trace(t),
                Answer::Trace(Err(e)) => self.tr.win.set_error(e),
                Answer::Findings(f) => self.tr.win.set_findings(f),
            }
        }
        if self.tr.rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        self.dhcp_help_window(ctx);
        let actions = self.tr.win.show(ctx, &self.topo);
        for a in actions {
            match a {
                TroubleshootAction::Highlight(t) => self.tr.highlight = t,
                TroubleshootAction::AskAi(text) => self.ask_ai(&text),
                TroubleshootAction::ApplyFix(edits, reason) => self.propose_fix(edits, reason),
                TroubleshootAction::TracePath { from, to, live } => self.start_trace(Some((from, to)), live),
                TroubleshootAction::Troubleshoot { live } => self.start_trace(None, live),
            }
        }
    }

    pub(super) fn start_trace(&mut self, path: Option<(NodeId, String)>, live: bool) {
        let topo = self.topo.clone();
        let applied = self.applied.clone();
        let exec = self.live_exec();
        let (tx, rx) = channel();
        self.tr.rx = Some(rx);
        std::thread::spawn(move || {
            let st = if live {
                ai_feat::live_state(&topo, applied.as_ref(), exec.as_ref())
            } else {
                None
            };
            let a = match path {
                Some((from, to)) => Answer::Trace(
                    pathtrace::trace(&topo, from, &to, st.as_ref()).map_err(|e| format!("{e:#}")),
                ),
                None => Answer::Findings(pathtrace::troubleshoot(&topo, st.as_ref())),
            };
            let _ = tx.send(a);
        });
    }
}

impl App {
    fn dhcp_help_window(&mut self, ctx: &egui::Context) {
        let mut open = self.tr.dhcp_help;
        egui::Window::new(tr("Så fungerar DHCP i Nätlabb")).default_pos(egui::pos2(240.0, 100.0))
            .open(&mut open)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label(
                    tr("DHCP ger enheter en adress automatiskt. I Nätlabb är en PC eller en router \
                     servern, och den kör en riktig dnsmasq i sin egen namnrymd."),
                );
                ui.add_space(6.0);
                ui.label(RichText::new(tr("Så gör du")).strong());
                ui.label(tr("1. Markera en PC eller router och öppna DHCP-server i sidopanelen."));
                ui.label(tr("2. Välj gränssnitt (undergränssnitt för VLAN går bra) och tryck Föreslå för en adresspool."));
                ui.label(tr("3. Bocka i Hämta adress med DHCP på klientens gränssnitt."));
                ui.label(tr("4. Bygg nätet. Aktiva lån och DHCP-logg visas när det är byggt."));
                ui.add_space(6.0);
                ui.label(RichText::new(tr("Steg i loggen (DORA)")).strong());
                ui.label(tr("Discover: klienten ropar efter en server. Offer: servern föreslår en adress."));
                ui.label(tr("Request: klienten ber om adressen. Ack: servern bekräftar och lånet startar."));
                ui.add_space(6.0);
                ui.label(
                    tr("Ligger servern i ett annat nät än klienterna behövs ett DHCP-relä på routern \
                     mellan dem. Tar poolen slut syns det som röda rader (ingen adress) i loggen."),
                );
            });
        self.tr.dhcp_help = open;
    }
}
