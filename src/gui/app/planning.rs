//! Adressplaneraren och "Vad händer om?": kopplar fönstren till ritningen.

use super::*;
use crate::gui::adressplan_win::AdressplanAction;

impl App {
    pub(super) fn planning_windows(&mut self, ctx: &egui::Context) {
        self.whatif.show(ctx, &self.topo);
        let guest = self.samtid_guest();
        if let Some(AdressplanAction::Apply(next)) = self.addrplan.show(ctx, &self.topo, guest) {
            // Alltid ett eget ångra-steg.
            self.last_edit = None;
            self.topo = *next;
        }
    }
}
