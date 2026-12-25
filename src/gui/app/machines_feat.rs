//! Labb på flera datorer: fönstret "Datorer", vart programmets frågor går och
//! vilka datorer som inte går att nå (se `crate::machines`).

use std::collections::HashSet;

use super::*;
use crate::machines::{self, LOCAL, Routes};

impl App {
    pub(super) fn machines_tick(&mut self, ctx: &egui::Context) {
        let in_use = self.applied.as_ref().map(machines::used_ids).unwrap_or_default();
        self.machines
            .show(ctx, &mut self.topo, &in_use.into_iter().collect());
        self.route_machines();
        let mut lost = HashSet::new();
        if let Some(fleet) = self.exec.as_ref().and_then(|e| e.fleet()) {
            for m in &self.topo.machines {
                if matches!(fleet.status(m.id), Some(Err(_))) {
                    lost.insert(m.id);
                }
            }
        }
        self.canvas.unreachable = lost;
    }

    /// Säger åt exekveraren var enheterna finns; det byggda går före det ritade.
    pub(super) fn route_machines(&self) {
        let Some(exec) = &self.exec else { return };
        match &self.applied {
            Some(a) => exec.set_topologies(&[a, &self.topo]),
            None => exec.set_topologies(&[&self.topo]),
        }
    }

    /// De andra datorer som det byggda nätet ligger på.
    pub(super) fn remote_machines(applied: &Topology) -> Vec<u32> {
        machines::used_ids(applied)
            .into_iter()
            .filter(|m| *m != LOCAL)
            .collect()
    }

    /// Fångst till Wireshark eller fil går bara på den här datorn: filen och
    /// pipen ligger här. Säger det och svarar `true` om gränssnittet finns
    /// någon annanstans.
    pub(super) fn capture_elsewhere(&mut self, argv: &[String]) -> bool {
        let routes = match &self.applied {
            Some(a) => Routes::of(&[a, &self.topo]),
            None => Routes::of(&[&self.topo]),
        };
        let m = routes.route(argv);
        if m == LOCAL {
            return false;
        }
        let name = machines::name_of(&self.topo, m);
        self.message(
            tr("Enheten ligger på en annan dator"),
            trf(format!(
                "Fångst till Wireshark eller fil går bara på den här datorn. Enheten ligger på {name}: \
                 välj Fånga paket, som visar paketen som text."
            )),
        );
        true
    }
}
