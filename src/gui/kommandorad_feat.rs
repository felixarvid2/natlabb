//! Kopplar [kommandoradens fönster](crate::gui) till appen: ångra-steg,
//! avläsningar i bakgrunden och spara.

use crate::i18n::tr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use super::*;
use crate::gui::kommandorad_win::{Effect, TermAction, TerminalWindow};
use crate::ios::Show;

#[derive(Default)]
pub(in crate::gui) struct TermState {
    pub(in crate::gui) win: TerminalWindow,
    reads: Vec<Read>,
}

/// En pågående avläsning.
struct Read {
    node: NodeId,
    cancel: Arc<AtomicBool>,
    rx: Receiver<String>,
}

impl App {
    pub(super) fn kommandorad_windows(&mut self, ctx: &egui::Context) {
        // Svar från trådarna.
        let mut i = 0;
        while i < self.term.reads.len() {
            let r = &self.term.reads[i];
            let text = match r.rx.try_recv() {
                Ok(text) => text,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    i += 1;
                    continue;
                }
                Err(_) => tr("% Avläsningen avbröts.").into(),
            };
            let node = self.term.reads.remove(i).node;
            if let Some(tab) = self.term.win.tab(node) {
                tab.print(&text);
                tab.waiting = false;
            }
        }
        for a in self.term.win.show(ctx, &self.topo, self.applied.as_ref()) {
            let TermAction::Cancel(node) = a;
            for r in self.term.reads.iter().filter(|r| r.node == node) {
                r.cancel.store(true, Ordering::SeqCst);
            }
        }
        let nodes: Vec<NodeId> = self.term.win.tabs.iter().map(|t| t.node).collect();
        for node in nodes {
            self.kommandorad_run(node);
        }
        if !self.term.reads.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn kommandorad_run(&mut self, node: NodeId) {
        loop {
            let Some(tab) = self.term.win.tab(node) else {
                return;
            };
            match tab.step(&mut self.topo, self.applied.as_ref()) {
                None => return,
                Some(Effect::Edited { before }) => {
                    // Ett ångra-steg per konfigurationssession, så länge inget
                    // annat har ändrat ritningen emellan.
                    let grouped = tab.group.as_ref() == Some(&*before);
                    tab.group = Some(self.topo.clone());
                    if !grouped {
                        self.undo.push(*before);
                        if self.undo.len() > MAX_UNDO {
                            self.undo.remove(0);
                        }
                    }
                    self.redo.clear();
                    self.last_edit = None;
                    self.skip = Skip::NoPush;
                }
                Some(Effect::Read(show)) => self.kommandorad_read(node, show),
                Some(Effect::Save) => {
                    tab.print(match self.path {
                        Some(_) => tr("Sparar labbfilen."),
                        None => tr("Välj var labbet ska sparas."),
                    });
                    self.do_save();
                }
                Some(Effect::Close) => {
                    self.term.win.tabs.retain(|t| t.node != node);
                    return;
                }
            }
        }
    }

    fn kommandorad_read(&mut self, node: NodeId, show: Show) {
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let (exec, stop) = (self.live_exec(), cancel.clone());
        std::thread::spawn(move || {
            let text = show.run(&mut |argv| {
                let Some(exec) = &exec else {
                    return Err(tr("Nätlabb är inte anslutet för root. Tryck på Anslut.").into());
                };
                let o = exec.run_cancellable(argv.to_vec(), Duration::from_secs(30), &stop);
                if o.code == Some(0) {
                    Ok(o.stdout)
                } else {
                    Err(o.stdout + &o.stderr)
                }
            });
            let _ = tx.send(text);
        });
        self.term.reads.push(Read { node, cancel, rx });
    }
}
