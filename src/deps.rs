//! Kontroll av programmen Nätlabb använder, med paketnamn så att det som
//! saknas kan installeras med en knapp.

/// Ett program som Nätlabb anropar.
#[derive(Clone, Debug)]
pub struct Tool {
    /// Kommandot, t.ex. `ovs-vsctl`.
    pub cmd: &'static str,
    /// Debian-/Ubuntupaketet som innehåller det.
    pub package: &'static str,
    /// Vad det behövs till, på svenska.
    pub why: &'static str,
    /// Behövs det för grundfunktionerna (namnrymder, kablar, bryggor)?
    pub required: bool,
}

/// Alla program, de nödvändiga först.
pub fn tools() -> &'static [Tool] {
    todo!()
}

/// Program som inte finns i `PATH` (eller i `/usr/sbin`, `/sbin`).
pub fn missing() -> Vec<&'static Tool> {
    todo!()
}

/// Kommandot (som root) som installerar paketen: `apt-get install -y ...`.
pub fn install_argv(_packages: &[&str]) -> Vec<String> {
    todo!()
}

/// Finns `/dev/kvm`, så att VM:ar går snabbt?
pub fn has_kvm() -> bool {
    todo!()
}
