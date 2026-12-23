//! Kortkommandon.

use super::*;

impl App {
    pub(super) fn shortcuts(&mut self, ctx: &egui::Context) {
        let typing = ctx.egui_wants_keyboard_input();
        let (mut save, mut new, mut open, mut redo, mut undo, mut f5, mut arrange) =
            (false, false, false, false, false, false, false);
        let mut assistant = false;
        ctx.input_mut(|i| {
            save = i.consume_key(Modifiers::COMMAND, Key::S);
            assistant = i.consume_key(Modifiers::COMMAND, Key::J);
            if !typing {
                new = i.consume_key(Modifiers::COMMAND, Key::N);
                open = i.consume_key(Modifiers::COMMAND, Key::O);
                redo = i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::Z)
                    || i.consume_key(Modifiers::COMMAND, Key::Y);
                undo = i.consume_key(Modifiers::COMMAND, Key::Z);
                f5 = i.consume_key(Modifiers::NONE, Key::F5);
                arrange = i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::L);
            }
        });
        if assistant {
            self.asst_toggle();
        }
        if save {
            self.do_save();
        }
        if new {
            self.request(After::New);
        }
        if open {
            self.request(After::Open);
        }
        if redo {
            self.redo();
        } else if undo {
            self.undo();
        }
        if f5 {
            self.build();
        }
        if arrange {
            self.auto_layout();
        }
    }
}
