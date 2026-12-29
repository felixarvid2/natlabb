//! Vilka SSH-inställningar användaren själv har ställt in eller sagt ja till. En
//! labbfil kan komma från någon annan, så en enhet serveras inte förrän
//! just dess inställningar (med användare och lösenord) är godkända här.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::model::{Node, NodeId, Topology};

/// Labb till nod till fingeravtryck.
type All = BTreeMap<String, BTreeMap<NodeId, String>>;

/// Fingeravtrycket av nodens inställningar.
pub fn fingerprint(n: &Node) -> String {
    let text = serde_json::to_vec(&n.ssh).unwrap_or_default();
    ring::digest::digest(&ring::digest::SHA256, &text)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Default)]
pub struct Approvals {
    all: All,
    file: Option<PathBuf>,
}

impl Approvals {
    /// Från `file` (saknas eller trasig: tomt).
    pub fn load(file: Option<PathBuf>) -> Approvals {
        let all = file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Approvals { all, file }
    }

    pub fn has(&self, lab: &str, n: &Node) -> bool {
        self.all
            .get(lab)
            .and_then(|m| m.get(&n.id))
            .is_some_and(|f| *f == fingerprint(n))
    }

    fn set(&mut self, lab: &str, n: &Node) -> bool {
        if n.ssh.is_empty() || self.has(lab, n) {
            return false;
        }
        self.all
            .entry(lab.into())
            .or_default()
            .insert(n.id, fingerprint(n));
        true
    }

    fn save(&self) {
        if let Some(f) = &self.file
            && let Ok(text) = serde_json::to_vec(&self.all)
        {
            let _ = super::keys::write_private(f, &text);
        }
    }

    /// Labbet har bytt namn (sparats som en ny fil): godkännandena följer med.
    pub fn renamed(&mut self, old: &str, new: &str, t: &Topology) {
        if old == new {
            return;
        }
        let mut changed = false;
        for n in &t.nodes {
            if self.has(old, n) {
                changed |= self.set(new, n);
            }
        }
        if changed {
            self.save();
        }
    }

    /// Allt i ritningen (användaren startade servern för filen).
    pub fn all(&mut self, lab: &str, t: &Topology) {
        self.nodes(lab, &t.nodes);
    }

    /// Precis de här enheterna, med de inställningar de har här.
    pub fn nodes(&mut self, lab: &str, nodes: &[Node]) {
        let mut changed = false;
        for n in nodes {
            changed |= self.set(lab, n);
        }
        if changed {
            self.save();
        }
    }

    /// Det som användaren ändrade i SSH-inställningarna från `before` till `after`.
    pub fn changes(&mut self, lab: &str, before: &Topology, after: &Topology) {
        let mut changed = false;
        for n in &after.nodes {
            if before.node(n.id).is_none_or(|o| o.ssh != n.ssh) {
                changed |= self.set(lab, n);
            }
        }
        if changed {
            self.save();
        }
    }
}
