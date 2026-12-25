//! Jobb som användaren startar från gränssnittet: konsol, paketfångst, ping, VM och
//! terminalfönster.

use super::*;

impl App {
    pub(super) fn console_argv(&self, node: NodeId, input: &str) -> Result<Vec<String>, String> {
        let Some(applied) = &self.applied else {
            return Err(tr("Nätet är inte byggt än. Tryck på Bygg (F5) och försök igen.").into());
        };
        if !self.exec_alive() {
            return Err(tr("Inte ansluten. Tryck på Anslut i verktygsfältet.").into());
        }
        if applied.node(node).is_none() {
            return Err(tr("Enheten fanns inte när nätet byggdes. Bygg om nätet.").into());
        }
        let argv = shell_words::split(input).map_err(|e| trf(format!("Fel i kommandot: {e}")))?;
        if argv.is_empty() {
            return Err(String::new());
        }
        let mut full: Vec<String> = Vec::new();
        if let Some(ns) = applied.node_ns(node) {
            full.extend(["ip", "netns", "exec"].map(String::from));
            full.push(ns);
        }
        full.extend(argv);
        Ok(full)
    }

    pub(super) fn run_console(&mut self, cid: u64, input: String) {
        let Some(node) = self.bottom.console_mut(cid).map(|c| c.node) else {
            return;
        };
        match self.console_argv(node, &input) {
            Err(m) => {
                if !m.is_empty()
                    && let Some(c) = self.bottom.console_mut(cid)
                {
                    c.print(m);
                }
            }
            Ok(argv) => {
                let Some(exec) = self.live_exec() else { return };
                let job = exec.spawn(argv);
                self.routes.insert(job, Route::Console(cid));
                if let Some(c) = self.bottom.console_mut(cid) {
                    c.job = Some(job);
                }
            }
        }
    }

    pub(super) fn stop_job(&mut self, job: JobId) {
        if let Some(e) = &self.exec {
            e.kill(job);
        }
    }

    pub(super) fn start_capture(&mut self, id: u64) {
        let (old, argv) = match self.bottom.capture_mut(id) {
            Some(c) => (c.job.take(), c.argv()),
            None => return,
        };
        if let Some(j) = old {
            self.stop_job(j);
            self.routes.remove(&j);
        }
        let exec = self.live_exec();
        let applied = self.applied.is_some();
        let spawned = match (&exec, applied) {
            (Some(e), true) => Some(e.spawn(argv.clone())),
            _ => None,
        };
        if let Some(j) = spawned {
            self.routes.insert(j, Route::Capture(id));
        }
        if let Some(c) = self.bottom.capture_mut(id) {
            c.job = spawned;
            if !applied {
                c.print(tr("Nätet är inte byggt än. Bygg det och tryck på Start."));
            } else if spawned.is_none() {
                c.print(tr("Inte ansluten. Tryck på Anslut i verktygsfältet."));
            } else {
                c.print(format!("$ {}", plan::cmd_line(&argv)));
            }
        }
    }

    pub(super) fn open_capture(&mut self, link: LinkId, at: NodeId) {
        let Some(l) = self.topo.link(link) else { return };
        let Some((own, peer)) = l.ends_for(at) else { return };
        let single = self.topo.node(at).is_some_and(|n| n.kind.is_single_iface());
        let (e1, e2) = if single { (peer, own) } else { (own, peer) };
        let node = e1.node;
        let Some(p) = self.topo.placement(e1, e2) else {
            self.message(
                tr("Kan inte fånga här"),
                tr("Kabelns ände har inget eget gränssnitt."),
            );
            return;
        };
        let name = self.topo.node(node).map(|n| n.name.clone()).unwrap_or_default();
        let title = format!("{name}: {}", p.ifname);
        let id = if let Some(c) = self.bottom.captures.iter().find(|c| c.title == title) {
            c.id
        } else {
            let id = self.bottom.alloc();
            let label = capture::point(&self.topo, link, Some(at))
                .map(|p| p.label)
                .unwrap_or_default();
            self.bottom.captures.push(Capture {
                kind: bottom::CapKind::Text,
                label,
                point: Some((link, Some(at))),
                fifo: None,
                id,
                title,
                ns: p.ns,
                ifname: p.ifname,
                filter: String::new(),
                show_mac: false,
                job: None,
                lines: VecDeque::new(),
            });
            id
        };
        self.bottom.active_capture = Some(id);
        self.bottom.tab = Tab::Capture;
        if self.bottom.capture_mut(id).is_some_and(|c| c.job.is_none()) {
            self.start_capture(id);
        }
    }

    pub(super) fn run_ping(&mut self, node: NodeId, line: String) {
        let Some(cid) = self.bottom.open_console(&self.topo, node) else {
            return;
        };
        let running = self.bottom.console_mut(cid).is_some_and(|c| c.job.is_some());
        if running {
            if let Some(c) = self.bottom.console_mut(cid) {
                c.print(tr("Ett kommando körs redan. Tryck på Avbryt först."));
            }
            return;
        }
        if let Some(c) = self.bottom.console_mut(cid) {
            let n = c.name.clone();
            c.print(format!("{n}# {line}"));
        }
        self.run_console(cid, line);
    }

    pub(super) fn open_terminal(&mut self, id: NodeId) {
        if self.applied.is_none() {
            self.message(
                tr("Nätet är inte byggt"),
                tr("Bygg nätet först, så att namnrymden finns."),
            );
            return;
        }
        let ns = self.applied.as_ref().and_then(|a| a.node_ns(id));
        let root = is_root();
        let mut inner: Vec<String> = Vec::new();
        if !root {
            inner.push("sudo".into());
        }
        match ns {
            Some(ns) => {
                inner.extend(["ip", "netns", "exec"].map(String::from));
                inner.push(ns);
                inner.push("bash".into());
            }
            None => inner.push(if root { "bash".into() } else { "-i".into() }),
        }
        self.spawn_terminal(inner);
    }

    /// Kör `inner` i ett nytt terminalfönster (första terminalemulatorn som finns).
    pub(super) fn spawn_terminal(&mut self, inner: Vec<String>) {
        let candidates: [(&str, &str); 7] = [
            ("x-terminal-emulator", "-e"),
            ("gnome-terminal", "--"),
            ("konsole", "-e"),
            ("xfce4-terminal", "-x"),
            ("alacritty", "-e"),
            ("kitty", ""),
            ("xterm", "-e"),
        ];
        for (term, flag) in candidates {
            let mut cmd = Command::new(term);
            if !flag.is_empty() {
                cmd.arg(flag);
            }
            cmd.args(&inner)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Ok(mut child) = cmd.spawn() {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return;
            }
        }
        self.message(
            tr("Hittade ingen terminal"),
            trf(format!(
                "Installera en terminalemulator, eller kör själv:\n{}",
                plan::cmd_line(&inner)
            )),
        );
    }
}
