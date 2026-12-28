//! Händelser från exekutorn: jobbrader, utgång, avläsningsrundor och statusbyte.
//! Dirigeras via `Route` (se `state.rs`) till konsol, fångst, logg, skript eller avläsning.

use super::*;

impl App {
    pub(super) fn handle_events(&mut self) {
        let events = match &self.exec {
            Some(e) => e.poll(),
            None => Vec::new(),
        };
        for ev in events {
            match ev {
                Event::Line { job, text, .. } => self.on_line(job, text),
                Event::Exit { job, code } => self.on_exit(job, code, None),
                Event::Error { job, message } => self.on_exit(job, None, Some(message)),
                // Planer körs av `backend` (se `transaction.rs`), inte som exekutorjobb.
                Event::PlanCmd { .. } | Event::PlanCmdDone { .. } | Event::PlanDone { .. } => {}
                Event::HelperDown { message } => {
                    self.exec = None;
                    self.routes.clear();
                    self.round = None;
                    self.install_down();
                    self.script_job = None;
                    self.bottom.script_running = false;
                    for c in &mut self.bottom.consoles {
                        c.job = None;
                    }
                    for c in &mut self.bottom.captures {
                        c.job = None;
                    }
                    self.running = None;
                    self.message(
                        tr("Hjälpprocessen har stannat"),
                        trf(format!("{message}\n\nTryck på Anslut för att starta den igen.")),
                    );
                }
            }
        }
    }

    pub(super) fn on_line(&mut self, job: JobId, text: String) {
        match self.routes.get(&job).cloned() {
            Some(Route::Console(id)) => {
                if let Some(line) = text.strip_prefix(crate::vmsys::agent::CONTROL) {
                    self.vm_control_line(job, line);
                } else if let Some(c) = self.bottom.console_mut(id) {
                    if text.starts_with("natlabb: ") {
                        c.print(trl(&text).to_string());
                    } else {
                        c.print(text);
                    }
                }
            }
            Some(Route::Grafana) => self.grafana_line(job, &text),
            Some(Route::Capture(id)) => {
                if let Some(c) = self.bottom.capture_mut(id) {
                    c.print(text);
                }
            }
            Some(Route::Deps(key)) => {
                if let Some(e) = self.bottom.log_mut(key) {
                    e.output.push_str(&text);
                    e.output.push('\n');
                }
            }
            Some(Route::Poll(_) | Route::Stp(_)) => {
                if let Some(r) = &mut self.round {
                    let b = r.buf.entry(job).or_default();
                    b.push_str(&text);
                    b.push('\n');
                }
            }
            Some(Route::Update(key)) => {
                if let Some(e) = self.bottom.log_mut(key) {
                    e.output.push_str(&text);
                    e.output.push('\n');
                }
            }
            Some(Route::Script) => {
                self.bottom.script_lines.push_back(text);
                while self.bottom.script_lines.len() > bottom::MAX_LINES {
                    self.bottom.script_lines.pop_front();
                }
            }
            Some(Route::Log(key)) => {
                if let Some(e) = self.bottom.log_mut(key) {
                    e.output.push_str(&text);
                    e.output.push('\n');
                }
            }
            None => {}
        }
    }

    pub(super) fn on_exit(&mut self, job: JobId, code: Option<i32>, error: Option<String>) {
        let Some(route) = self.routes.remove(&job) else {
            return;
        };
        match route {
            Route::Console(id) => {
                self.vm_job_ended(job);
                if let Some(c) = self.bottom.console_mut(id) {
                    if c.job == Some(job) {
                        c.job = None;
                    }
                    if let Some(m) = error {
                        c.print(trf(format!("Fel: {m}")));
                    } else if code != Some(0) {
                        match code {
                            Some(n) => c.print(trf(format!("[avslutades med kod {n}]"))),
                            None => c.print(tr("[avbrutet]")),
                        }
                    }
                }
            }
            Route::Grafana => self.grafana_exit(job, error),
            Route::Capture(id) => {
                self.capture_ended(id);
                if let Some(c) = self.bottom.capture_mut(id) {
                    if c.job == Some(job) {
                        c.job = None;
                    }
                    match error {
                        Some(m) => c.print(trf(format!("Fel: {m}"))),
                        None => c.print(tr("[fångsten avslutades]")),
                    }
                }
            }
            Route::Poll(ns) => {
                let mut done = false;
                if let Some(r) = &mut self.round
                    && r.pending.remove(&job).is_some()
                {
                    let buf = r.buf.remove(&job).unwrap_or_default();
                    if error.is_none() && !buf.trim().is_empty() {
                        status::parse_into(&mut r.map, ns.as_deref(), &buf);
                    }
                    done = r.pending.is_empty();
                }
                if done {
                    self.finish_round();
                }
            }
            Route::Stp(bridge) => {
                let mut done = false;
                if let Some(r) = &mut self.round
                    && r.pending.remove(&job).is_some()
                {
                    let buf = r.buf.remove(&job).unwrap_or_default();
                    if error.is_none() && code == Some(0) {
                        match bridge {
                            Some(name) => {
                                let b = crate::rstpd::parse_state(&buf)
                                    .unwrap_or_else(|| crate::stp::parse_ovs(&buf));
                                r.stp.insert(name, b);
                            }
                            None => r.stp.extend(crate::stp::parse_links(&buf)),
                        }
                    }
                    done = r.pending.is_empty();
                }
                if done {
                    self.finish_round();
                }
            }
            Route::Update(key) => self.install_exit(key, code, error),
            Route::Deps(key) => self.deps_exit(key, code, error),
            Route::Script => {
                self.script_job = None;
                let b = &mut self.bottom;
                b.script_running = false;
                match error {
                    Some(m) => {
                        b.script_lines.push_back(trf(format!("Fel: {m}")));
                        b.script_exit = Some(Some(-1));
                    }
                    None => b.script_exit = Some(code),
                }
            }
            Route::Log(key) => {
                self.vm_job_ended(job);
                if let Some(e) = self.bottom.log_mut(key) {
                    if let Some(m) = error {
                        e.output.push_str(&format!("{m}\n"));
                        e.status = LogStatus::Failed;
                    } else if code == Some(0) {
                        e.status = LogStatus::Ok;
                    } else {
                        e.status = LogStatus::Failed;
                    }
                }
            }
        }
    }

    pub(super) fn finish_round(&mut self) {
        let Some(r) = self.round.take() else { return };
        let status = r.map;
        if let Some(applied) = &self.applied {
            for l in &applied.links {
                let mut sum = 0u64;
                let mut any = false;
                for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                    if let Some(p) = applied.placement(ep, peer)
                        && let Some(s) = status.get(&(p.ns, p.ifname))
                    {
                        sum += s.rx_packets + s.tx_packets;
                        any = true;
                    }
                }
                if any {
                    if self.prev_counters.get(&l.id).is_some_and(|prev| sum > *prev) {
                        self.activity.insert(l.id, 1.0);
                    }
                    self.prev_counters.insert(l.id, sum);
                }
            }
        }
        self.status = status;
        self.stp = r.stp;
        self.rec_status();
        self.ov_after_poll();
    }

    pub(super) fn poll_status(&mut self, dt: f32) {
        for v in self.activity.values_mut() {
            *v = (*v - dt * 0.7).max(0.0);
        }
        self.activity.retain(|_, v| *v > 0.0);
        let Some(applied) = &self.applied else { return };
        if self.running.is_some() {
            return;
        }
        let Some(exec) = self.live_exec() else { return };
        if let Some(r) = &self.round {
            if r.started.elapsed() > Duration::from_secs(10) {
                let jobs: Vec<JobId> = r.pending.keys().copied().collect();
                for j in jobs {
                    self.routes.remove(&j);
                    exec.kill(j);
                }
                self.round = None;
            } else {
                return;
            }
        }
        if self
            .last_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.last_poll = Some(Instant::now());
        let mut nss: Vec<Option<String>> = vec![None];
        nss.extend(
            applied
                .nodes
                .iter()
                .filter_map(|n| n.netns())
                .map(|n| Some(n.to_string())),
        );
        let others = Self::remote_machines(applied);
        let mut round = PollRound {
            pending: HashMap::new(),
            buf: HashMap::new(),
            map: StatusMap::new(),
            stp: Default::default(),
            started: Instant::now(),
        };
        for ns in nss {
            let job = exec.spawn(status::query_argv(ns.as_deref()));
            round.pending.insert(job, ns.clone());
            self.routes.insert(job, Route::Poll(ns));
        }
        // De andra datorernas egna gränssnitt (switchportar och vethändar).
        for m in &others {
            let job = exec.spawn(crate::machines::on(*m, &status::query_argv(None)));
            round.pending.insert(job, None);
            self.routes.insert(job, Route::Poll(None));
        }
        // Spanning tree läses bara av när någon switch kör det.
        let mut kernel = false;
        let mut queries = Vec::new();
        for n in applied
            .nodes
            .iter()
            .filter(|n| n.kind.is_switch() && n.switch.stp)
        {
            if n.kind == crate::model::NodeKind::OvsSwitch {
                let argv = crate::stp::ovs_show_argv(n.switch.rstp, &n.name);
                queries.push((Some(n.name.clone()), argv));
            } else if n.switch.rstp {
                let argv = crate::rstpd::show_argv(n.id);
                let argv = match n.machine {
                    Some(m) => crate::machines::on(m, &argv),
                    None => argv,
                };
                queries.push((Some(n.name.clone()), argv));
            } else {
                kernel = true;
            }
        }
        if kernel {
            let argv = ["ip", "-d", "-j", "link", "show"].map(String::from).to_vec();
            for m in &others {
                queries.push((None, crate::machines::on(*m, &argv)));
            }
            queries.push((None, argv));
        }
        for (bridge, argv) in queries {
            let job = exec.spawn(argv);
            round.pending.insert(job, None);
            self.routes.insert(job, Route::Stp(bridge));
        }
        self.round = Some(round);
    }
}
