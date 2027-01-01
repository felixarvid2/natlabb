//! Läsning och skrivning för en inloggad klient, gemensamt för protokollen:
//! behörighet, auktorisation, lås, kommandologg och vägen in i ritningen.

use serde_json::Value;

use super::tree::{self, Op};
use super::{Error, Tag, data};
use crate::model::{NodeId, Topology};
use crate::ssh::audit::{self, Outcome};
use crate::ssh::cli::{By, Host};

/// Det protokollen behöver utöver [`Host`].
pub trait Datastore: Host {
    /// Låser running för sessionen. `Err` är den som har låset.
    fn lock_running(&self, by: &By) -> Result<(), u64>;
    /// Falskt om sessionen inte hade låset.
    fn unlock_running(&self, by: &By) -> bool;
    fn lock_holder(&self, device: NodeId) -> Option<u64>;
    /// Avslutar en annan NETCONF-session på enheten. Falskt om den saknas.
    fn kill_session(&self, by: &By, id: u64) -> bool;
}

/// En klient och det den får.
pub struct Client<'a> {
    pub host: &'a dyn Datastore,
    pub by: By,
    pub privilege: u8,
    /// Står i kommandologgen.
    pub protocol: &'static str,
}

/// Det som skickas till root för att läsa räknare och länkstatus.
fn links_argv(built: &Topology, device: NodeId) -> Option<Vec<String>> {
    let n = built.node(device)?;
    let mut argv = vec!["ip".to_string()];
    if let Some(ns) = n.netns() {
        argv.extend(["-n".to_string(), ns.to_string()]);
    }
    argv.extend(["-s", "-j", "addr", "show"].map(String::from));
    Some(argv)
}

fn denied() -> Error {
    Error::new(Tag::AccessDenied, "Behörighet nekad: skrivning kräver nivå 15.")
}

impl Client<'_> {
    fn log(&self, command: &str, outcome: Outcome, detail: &str) {
        let line = audit::mask(Some(command), command);
        let detail = match detail {
            "" => self.protocol.to_string(),
            d => format!("{}: {d}", self.protocol),
        };
        self.host.audit_command(&self.by, &line, outcome, &detail);
    }

    fn authorize(&self, command: &str) -> Result<(), Error> {
        self.host.authorize(&self.by, command).map_err(|e| {
            self.log(command, Outcome::Denied, "");
            Error::new(Tag::AccessDenied, e.trim_start_matches("% ").to_string())
        })
    }

    fn current(&self) -> Result<(std::sync::Arc<Topology>, Value), Error> {
        let (topo, _) = self.host.view();
        let tree = data::config(&topo, self.by.device)
            .ok_or_else(|| Error::new(Tag::OperationFailed, "Enheten finns inte längre."))?;
        Ok((topo, tree))
    }

    /// Enhetens träd; med `state` även länkstatus och räknare.
    pub fn read(&self, state: bool) -> Result<Value, Error> {
        let command = "show running-config";
        self.authorize(command)?;
        let (_, mut tree) = self.current()?;
        if state {
            let (_, built) = self.host.view();
            let out = built
                .as_deref()
                .and_then(|b| links_argv(b, self.by.device))
                .and_then(|argv| self.host.read(&argv).ok());
            data::add_state(&mut tree, out.as_deref());
        }
        self.log(command, Outcome::Ok, "");
        Ok(tree)
    }

    /// Som [`Client::read`] men utan auktorisation och loggrad: för en
    /// prenumerations mätningar efter den första läsningen.
    pub fn sample(&self) -> Result<Value, Error> {
        let (_, mut tree) = self.current()?;
        let (_, built) = self.host.view();
        let out = built
            .as_deref()
            .and_then(|b| links_argv(b, self.by.device))
            .and_then(|argv| self.host.read(&argv).ok());
        data::add_state(&mut tree, out.as_deref());
        Ok(tree)
    }

    fn check_writer(&self) -> Result<(), Error> {
        if self.privilege < 15 {
            self.log("configure terminal", Outcome::Denied, "");
            return Err(denied());
        }
        match self.host.lock_holder(self.by.device) {
            Some(holder) if holder != self.by.session => {
                Err(Error::new(Tag::InUse, "Datalagret är låst av en annan session."))
            }
            _ => Ok(()),
        }
    }

    /// Det `ops` skulle ge, prövat men inte gjort.
    pub fn prepare(&self, ops: &[Op]) -> Result<Vec<data::Change>, Error> {
        let (topo, mut tree) = self.current()?;
        for op in ops {
            tree::apply(&mut tree, op)?;
        }
        let changes = data::changes(&topo, self.by.device, &tree)?;
        let edits: Vec<_> = changes.iter().map(|c| c.edit.clone()).collect();
        let (new, _) = crate::ios::apply(&topo, &edits, "")
            .map_err(|e| Error::new(Tag::InvalidValue, e.trim_start_matches("% ").to_string()))?;
        if crate::ssh::scope::new_errors(&topo, &new) {
            return Err(Error::new(
                Tag::InvalidValue,
                "Ändringen ger fel i ritningen och gjordes inte.",
            ));
        }
        Ok(changes)
    }

    /// Gör alla ändringarna, eller ingen.
    pub fn write(&self, ops: &[Op]) -> Result<(), Error> {
        self.check_writer()?;
        let changes = self.prepare(ops)?;
        if changes.is_empty() {
            return Ok(());
        }
        self.authorize("configure terminal")?;
        let commands: Vec<&String> = changes.iter().flat_map(|c| &c.commands).collect();
        for command in &commands {
            self.authorize(command)?;
        }
        let edits = changes.iter().map(|c| c.edit.clone()).collect();
        let result = self.host.apply(&self.by, edits, String::new());
        let outcome = if result.is_ok() {
            Outcome::Ok
        } else {
            Outcome::Failed
        };
        for command in &commands {
            self.log(command, outcome, "");
        }
        result
            .map(drop)
            .map_err(|e| Error::new(Tag::OperationFailed, e.trim_start_matches("% ").to_string()))
    }
}
