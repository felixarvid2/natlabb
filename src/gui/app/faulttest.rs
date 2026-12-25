//! Feltest: kopplar fönstret i `faulttest_win` till det byggda nätet och hjälpprocessen.

use std::sync::Arc;

use super::*;
use crate::control::{Pending, Response};
use crate::faulttest::{self, Exec, Request as FaultRequest};
use crate::gui::faulttest_win::FaulttestAction;

impl App {
    pub(super) fn faulttest_windows(&mut self, ctx: &egui::Context) {
        let built = self.applied.is_some();
        let topo = self.applied.as_ref().unwrap_or(&self.topo);
        match self.ft.show(ctx, topo, built, self.path.as_deref()) {
            Some(FaulttestAction::Start(req)) => {
                if let Some((why, _)) = self.faulttest_start(req, None) {
                    self.message(tr("Feltestet kan inte startas"), why);
                }
            }
            None => {}
        }
    }

    /// Bygge och rivning väntar tills feltestet har återställt felet.
    pub(super) fn faulttest_blocks(&mut self) -> bool {
        let running = self.ft.running();
        if running {
            self.toast(tr("Vänta tills feltestet är klart, eller avbryt det."));
        }
        running
    }

    /// `Some` = kunde inte starta: varför, och AI:ns förfrågan tillbaka att svara på.
    fn faulttest_start(
        &mut self,
        req: FaultRequest,
        pending: Option<Pending>,
    ) -> Option<(String, Option<Pending>)> {
        let why = if self.ft.running() {
            "Ett feltest pågår redan."
        } else if self.running.is_some() || self.tx.busy() {
            "Vänta tills bygget är klart."
        } else if self.backend == Backend::DryRun {
            "Torrkörning: det finns inget byggt nät att testa."
        } else if self.applied.is_none() {
            "Bygg nätet först."
        } else {
            ""
        };
        if !why.is_empty() {
            return Some((why.into(), pending));
        }
        let Some(exec) = self.live_exec() else {
            self.exec = None;
            self.connect = Some((Then::Nothing, 0));
            return Some((
                "Nätlabb är inte anslutet för root. Anslut och försök igen.".into(),
                pending,
            ));
        };
        let Some(topo) = self.applied.clone() else {
            return Some(("Bygg nätet först.".into(), pending));
        };
        let run: Exec = Arc::new(move |argv: &[String], timeout| exec.run_blocking(argv.to_vec(), timeout));
        self.ft.start(topo, self.plan_opts(), req, run, pending);
        None
    }

    /// `natlabb_faulttest` från en AI, redan godkänd.
    pub(crate) fn ai_faulttest(
        &mut self,
        p: Pending,
        fel: &[String],
        mellan: &[String],
        sekunder: Option<u32>,
        tjanster: &[String],
    ) {
        let parsed = self.applied.as_ref().map(|t| {
            Ok::<_, anyhow::Error>(FaultRequest {
                faults: fel
                    .iter()
                    .map(|s| faulttest::parse_fault(t, s))
                    .collect::<anyhow::Result<_>>()?,
                pairs: mellan
                    .iter()
                    .map(|s| faulttest::parse_pair(s))
                    .collect::<anyhow::Result<_>>()?,
                seconds: sekunder.unwrap_or(faulttest::DEFAULT_SECS),
                services: tjanster
                    .iter()
                    .map(|s| faulttest::parse_service(t, s))
                    .collect::<anyhow::Result<_>>()?,
            })
        });
        let fail = |p: Pending, message: String| {
            p.reply(Response {
                ok: false,
                message,
                data: serde_json::Value::Null,
            })
        };
        match parsed {
            None => fail(p, "Bygg nätet först.".into()),
            Some(Err(e)) => fail(p, format!("{e:#}")),
            Some(Ok(req)) => {
                if let Some((why, Some(p))) = self.faulttest_start(req, Some(p)) {
                    fail(p, why);
                }
            }
        }
    }
}
