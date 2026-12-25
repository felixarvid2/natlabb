//! Kortkommandon, ur tabellen i `crate::actions`.

use super::*;
use crate::actions::{self, Keys};

impl App {
    pub(super) fn shortcuts(&mut self, ctx: &egui::Context) {
        let typing = ctx.egui_wants_keyboard_input();
        let mut all: Vec<_> = actions::DEFS
            .iter()
            .filter(|d| d.keys == Keys::Always || (d.keys == Keys::Idle && !typing))
            .flat_map(|d| d.shortcuts.iter().map(move |s| (s, d.cmd)))
            .collect();
        // egui bortser från ett extra Skift, så de med Skift måste tas först.
        all.sort_by_key(|(s, _)| !s.shift);
        let mut run = Vec::new();
        ctx.input_mut(|i| {
            for (s, cmd) in all {
                let mut m = if s.ctrl {
                    Modifiers::COMMAND
                } else {
                    Modifiers::NONE
                };
                if s.shift {
                    m |= Modifiers::SHIFT;
                }
                if Key::from_name(s.key).is_some_and(|k| i.consume_key(m, k)) && !run.contains(&cmd) {
                    run.push(cmd);
                }
            }
        });
        for cmd in run {
            self.run_cmd(cmd);
        }
    }
}
