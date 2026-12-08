//! Välkomstfönstret som visas första gången (och från Hjälp-menyn).

use eframe::egui;

use crate::deps::Tool;

/// Vad användaren valde i välkomstfönstret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WelcomeAction {
    /// Starta den interaktiva guiden.
    StartTutorial,
    /// Öppna en mall (id i `templates::all()`).
    OpenTemplate(String),
    /// Börja med en tom ritning.
    Empty,
    /// Installera paketen (körs som root av appen).
    InstallPackages(Vec<String>),
    /// Stäng fönstret utan att välja.
    Close,
}

/// Visar välkomstfönstret mitt i fönstret. `missing` är det som saknas
/// (`deps::missing()`), `has_kvm` om VM:ar går snabbt. Returnerar ett val när
/// användaren klickat.
pub fn show(_ctx: &egui::Context, _missing: &[&Tool], _has_kvm: bool) -> Option<WelcomeAction> {
    todo!()
}
