//! Programmets sida av verktygen för `natlabb ai FIL`: allt körs på ritningen
//! i filen. Inget byggs och inget i datorns nät läses.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::mask;
use super::tools::{Host, ToolReply};
use super::tutor;
use crate::control::{self, Request, Response};
use crate::model::Topology;
use crate::{pathtrace, validate};

#[derive(Default)]
pub struct Lab {
    pub topo: Topology,
    /// Beskrivningar av det som ändrats.
    pub changes: Vec<String>,
    /// Ändringar nekas (för `--check` och handledaren).
    pub read_only: bool,
    /// Vad handledaren rättar.
    pub exercise: tutor::Exercise,
}

fn resp(ok: bool, message: impl Into<String>, data: Value) -> Response {
    Response {
        ok,
        message: message.into(),
        data,
    }
}

impl Lab {
    pub fn handle(&mut self, req: Request) -> Response {
        match req {
            Request::GetNetwork => resp(
                true,
                format!(
                    "{} enheter, {} kablar.",
                    self.topo.nodes.len(),
                    self.topo.links.len()
                ),
                json!({"topology": &self.topo, "mode": "fil (inget byggs)", "built": false,
                    "problems": validate::validate(&self.topo).into_iter().map(|p| p.message).collect::<Vec<_>>()}),
            ),
            Request::Edit { mut edits } | Request::ProposeEdits { mut edits, .. } => {
                if self.read_only {
                    return resp(false, "Ändringar är avstängda här.", Value::Null);
                }
                mask::keep_passwords(&self.topo, &mut edits);
                let mut t = self.topo.clone();
                let mut lines = Vec::new();
                for (i, e) in edits.iter().enumerate() {
                    match control::apply_edit(&mut t, e) {
                        Ok(d) => lines.push(d),
                        Err(er) => {
                            return resp(
                                false,
                                format!("Ändring {} misslyckades: {er:#}. Inget ändrades.", i + 1),
                                Value::Null,
                            );
                        }
                    }
                }
                self.topo = t;
                let message = lines.join("; ");
                self.changes.extend(lines);
                resp(true, message, Value::Null)
            }
            Request::Grade => tutor::grade(
                &self.exercise,
                &self.topo,
                None,
                &Default::default(),
                &Default::default(),
            ),
            Request::AddressPlan {
                nat,
                lank31,
                gateway_sist,
            } => crate::adressplan::mcp_reply(&self.topo, &nat, lank31, gateway_sist),
            Request::WhatIf { utan, svaga_punkter } => {
                crate::vadhanderom::mcp_reply(&self.topo, &utan, svaga_punkter)
            }
            Request::Check => {
                let problems = validate::validate(&self.topo);
                let ok = !validate::has_errors(&problems);
                let list: Vec<String> = problems.into_iter().map(|p| p.message).collect();
                let message = if list.is_empty() {
                    "Inga problem.".into()
                } else {
                    list.join("; ")
                };
                resp(ok, message, json!(list))
            }
            Request::Trace { from, to } => {
                let Some(f) = self.topo.nodes.iter().find(|n| n.name == from) else {
                    return resp(false, format!("Enheten {from} finns inte."), Value::Null);
                };
                match pathtrace::trace(&self.topo, f.id, &to, None) {
                    Ok(t) => resp(
                        true,
                        pathtrace::report(&self.topo, &t),
                        control::trace_json(&self.topo, &t),
                    ),
                    Err(e) => resp(false, format!("{e:#}"), Value::Null),
                }
            }
            Request::Troubleshoot { device } => {
                let mut f = pathtrace::troubleshoot(&self.topo, None);
                if let Some(d) = device {
                    match self.topo.nodes.iter().find(|n| n.name == d) {
                        Some(n) => f.retain(|x| x.node == Some(n.id)),
                        None => {
                            return resp(false, format!("Enheten {d} finns inte."), Value::Null);
                        }
                    }
                }
                resp(
                    true,
                    pathtrace::report_findings(&self.topo, &f),
                    Value::Array(f.iter().map(|x| control::finding_json(&self.topo, x)).collect()),
                )
            }
            Request::Netbox { action, site, prefix } => crate::netbox::ai_reply(
                &crate::netbox::Store::default(),
                &self.topo,
                &action,
                site.as_deref(),
                prefix.as_deref(),
            ),
            _ => resp(
                false,
                "Det går inte här: kommandot arbetar bara med ritningen i filen. Bygg med `sudo natlabb apply FIL`.",
                Value::Null,
            ),
        }
    }
}

/// Verktygens värd över ett labb i minnet.
pub fn host(lab: Arc<Mutex<Lab>>) -> Host {
    Arc::new(move |req| {
        let mut lab = lab.lock().unwrap_or_else(|e| e.into_inner());
        let response = lab.handle(req);
        ToolReply {
            response,
            secrets: mask::secrets(&lab.topo),
        }
    })
}
