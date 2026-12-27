//! Larmen från övervakningen (`crate::monitor`): statusfilerna läses så länge
//! nätet är byggt och visas som varningar på ritytan och i Nätverksöversikten.

use super::*;
use crate::monitor;
use crate::validate::{Problem, Severity};

impl App {
    /// Läser övervakarnas statusfiler och räknar om larmen.
    pub(super) fn alarm_tick(&mut self) {
        let monitors: Vec<(NodeId, String, usize)> = self
            .applied
            .iter()
            .flat_map(|t| t.nodes.iter())
            .flat_map(|n| {
                n.ns.services
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| monitor::is_monitor(s) && !monitor::targets(s).is_empty())
                    .map(|(i, _)| (n.id, n.name.clone(), i))
            })
            .collect();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut alarms = Vec::new();
        for (id, name, i) in monitors {
            let key = format!("alarm:{name}:{i}");
            let argv = vec!["cat".to_string(), monitor::status_file(&name, i)];
            self.live_want(key.clone(), argv, 3_000);
            let Some(o) = self.live.out.get(&key).filter(|o| o.error.is_none()) else {
                continue;
            };
            let status = monitor::parse_status(&o.text);
            let Some(built) = &self.applied else { continue };
            if status.stale(now) {
                continue;
            }
            alarms.extend(
                monitor::alarms(built, id, &status)
                    .into_iter()
                    .map(|(node, message)| Problem {
                        severity: Severity::Warning,
                        node: Some(node),
                        link: None,
                        message,
                    }),
            );
        }
        if alarms != self.alarms {
            self.alarms = alarms;
            self.ov_changed();
        }
    }

    /// Kontrollens problem tillsammans med larmen.
    pub(super) fn problems_and_alarms(&self) -> Vec<Problem> {
        self.problems
            .iter()
            .chain(&self.alarms)
            .cloned()
            .chain(self.siem_alarms())
            .collect()
    }
}
