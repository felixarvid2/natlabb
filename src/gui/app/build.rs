//! Bygga och riva nätet: val av väg (direkt/manuellt), anslutning (lösenord) och avbrott. Själva
//! förhandsgranskningen och körningen via backend ligger i `transaction.rs`.

use super::*;

impl App {
    pub(super) fn build(&mut self) {
        if self.faulttest_blocks() {
            return;
        }
        self.ssh_built_by_user();
        if self.mode == Mode::Direct {
            // Bygger direkt: F5 bygger väntande ändringar utan paus.
            if !direct::same_net(&self.applied.clone().unwrap_or_default(), &self.topo) {
                self.pending_since = Some(Instant::now() - Duration::from_secs(1));
            }
            return;
        }
        self.problems = validate::validate(&self.topo);
        if validate::has_errors(&self.problems) {
            self.bottom.tab = Tab::Problems;
            self.message(
                tr("Nätet kan inte byggas"),
                tr("Det finns fel i topologin. Se fliken Problem längst ner, rätta dem och försök igen."),
            );
            return;
        }
        if self.running.is_some() || self.tx.busy() {
            return;
        }
        if self.exec_alive() {
            self.build_now();
        } else {
            self.exec = None;
            self.connect = Some((Then::Build, 0));
        }
    }

    pub(super) fn teardown(&mut self) {
        if self.faulttest_blocks() {
            return;
        }
        if self.applied.is_none() || self.running.is_some() || self.tx.busy() {
            return;
        }
        if self.mode == Mode::Direct {
            self.confirm_riv = true;
        } else {
            self.teardown_real();
        }
    }

    pub(super) fn teardown_real(&mut self) {
        if self.applied.is_none() || self.running.is_some() {
            return;
        }
        self.traffic.stop();
        if self.exec_alive() {
            self.teardown_now();
        } else {
            self.exec = None;
            self.connect = Some((Then::Teardown, 0));
        }
    }

    /// Byggtillståndet hör till körsättet. En simulering får varken riva
    /// datorns nät eller bli utgångspunkt för nästa riktiga ändringsplan.
    pub(super) fn change_backend(&mut self, next: Backend) {
        self.traffic.stop();
        self.kill_jobs();
        self.exec = None;
        if next == Backend::DryRun {
            self.before_dry_run = self.applied.take();
            self.pending_since =
                (self.mode == Mode::Direct && !self.topo.nodes.is_empty()).then(Instant::now);
        } else if self.backend == Backend::DryRun {
            self.applied = self.before_dry_run.take();
            self.pending_since = None;
            if self.mode == Mode::Direct
                && !direct::same_net(self.applied.as_ref().unwrap_or(&Topology::default()), &self.topo)
            {
                self.toast(tr(
                    "Torrkörningen är avslutad. Anslut och tryck F5 för att bygga ritningen.",
                ));
            }
        }
        self.backend = next;
        self.last_change = None;
        self.status.clear();
        self.stp.clear();
        self.activity.clear();
        self.prev_counters.clear();
    }

    pub(super) fn do_connect(&mut self, then: Then) {
        match Executor::start(self.backend) {
            Ok(e) => {
                self.exec = Some(e);
                match then {
                    Then::Build => self.build_now(),
                    Then::Teardown => self.teardown_now(),
                    Then::Nothing => self.toast(tr("Ansluten.")),
                    Then::RunScript(p) => self.run_script_now(p),
                    Then::Discover => self.discover_now(),
                    Then::Install(p) => self.install_now(p),
                    Then::StartVm(id, p) => self.vm_spawn(id, p),
                    Then::InstallDeps(p) => self.install_deps_now(p),
                    Then::InstallAz => self.az_install_now(),
                }
            }
            Err(e) => self.message(
                tr("Kunde inte få root-behörighet"),
                trf(format!(
                    "{e:#}\n\nStarta programmet med sudo, eller välj pkexec/sudo och se till att du får köra det."
                )),
            ),
        }
    }

    /// Bygget är godkänt att börja: räkna ut förhandsgranskningen (se `transaction.rs`).
    pub(super) fn build_now(&mut self) {
        if self.live_exec().is_none() || self.tx.busy() {
            return;
        }
        self.start_preview(TxPurpose::Build);
    }

    /// Dödar konsolkommandon, fångster och statusfrågor.
    pub(super) fn kill_jobs(&mut self) {
        let exec = self.exec.clone();
        let mut jobs: Vec<JobId> = Vec::new();
        for c in &mut self.bottom.consoles {
            jobs.extend(c.job.take());
        }
        for c in &mut self.bottom.captures {
            jobs.extend(c.job.take());
        }
        if let Some(r) = self.round.take() {
            jobs.extend(r.pending.keys().copied());
        }
        jobs.extend(self.feat.vm_jobs.drain().map(|(_, j)| j));
        self.feat.vm_queue.clear();
        if let Some(e) = exec {
            for j in jobs {
                e.kill(j);
            }
        }
        self.routes.retain(|j, r| {
            matches!(
                r,
                Route::Log(_) | Route::Script | Route::Update(_) | Route::Deps(_)
            ) || self.feat.vm_jobs.values().any(|v| v == j)
        });
    }
}
