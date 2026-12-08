//! Den interaktiva guiden: steg för steg från tom ritning till en lyckad
//! ping, ungefär som labb 01A. Varje steg känner själv av när det är klart.

use eframe::egui;

use crate::model::{NodeKind, Topology};

/// Del av fönstret som guiden vill peka ut. Appen ritar en pulserande ram
/// runt den (`Tutorial::highlight`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Highlight {
    None,
    /// Knappen för en enhetstyp i paletten till vänster.
    Palette(NodeKind),
    /// Verktyget Kabel.
    CableTool,
    /// Panelen till höger (egenskaper).
    Inspector,
    /// Ritytan.
    Canvas,
    /// Bygg-knappen / lägesväljaren.
    BuildButton,
    /// Konsolfliken längst ner.
    ConsoleTab,
}

/// Det appen berättar för guiden varje bildruta.
#[derive(Clone, Debug, Default)]
pub struct TutorialInput {
    /// Har topologin byggts (`applied` är satt och i takt med ritningen)?
    pub built: bool,
    /// Har en konsol öppnats sedan guiden startade?
    pub console_opened: bool,
    /// Har en ping fått svar (en rad med "bytes from" i en konsol) sedan guiden startade?
    pub ping_ok: bool,
}

/// Vad användaren gjorde i guidens ruta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TutorialAction {
    None,
    /// Avsluta guiden.
    Close,
    /// Gör det här steget åt mig (appen utför det, t.ex. lägger ut en dator).
    DoStep,
}

pub struct Tutorial {
    // Implementationen väljer fälten.
}

impl Tutorial {
    pub fn new() -> Self {
        todo!()
    }

    /// Uppdaterar vilket steg som är aktuellt utifrån ritningen och `input`.
    pub fn update(&mut self, _topo: &Topology, _input: &TutorialInput) {
        todo!()
    }

    /// Ritar guidens ruta (nere till höger över ritytan) med stegets text,
    /// "Steg 3 av 8", knapparna "Gör det åt mig" och "Avsluta guiden".
    pub fn show(&mut self, _ctx: &egui::Context, _area: egui::Rect) -> TutorialAction {
        todo!()
    }

    pub fn highlight(&self) -> Highlight {
        todo!()
    }

    /// Genomför det aktuella steget åt användaren (för "Gör det åt mig").
    /// Returnerar en beskrivning, eller `None` om steget kräver något
    /// användaren måste göra själv (t.ex. att köra ping i konsolen).
    pub fn do_step(&mut self, _topo: &mut Topology) -> Option<String> {
        todo!()
    }

    pub fn finished(&self) -> bool {
        todo!()
    }
}

impl Default for Tutorial {
    fn default() -> Self {
        Tutorial::new()
    }
}
