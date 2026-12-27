//! Mätvärden i programmet: avläsningen till fönstret och Grafanas
//! vidarekoppling (som lever bara så länge programmet kör).

use super::*;
use crate::gui::matvarden_win::{Ask, MetricsWindow};
use crate::matvarden::{self, api, grafana, view};

#[derive(Default)]
pub(super) struct MetricsState {
    pub win: MetricsWindow,
    /// Vidarekopplingen: jobbet, noden den går till och porten när den är klar.
    pub forward: Option<(JobId, String, Option<u16>)>,
}

/// Grafanas startsida genom vidarekopplingen.
fn url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/d/natlabb-oversikt")
}

impl App {
    pub(super) fn metrics_windows(&mut self, ctx: &egui::Context) {
        if self.matt.win.open
            && let Some(applied) = self.applied.clone()
            && let Some(&(id, index)) = matvarden::servers(&applied).first()
            && let Some(n) = applied.node(id)
        {
            let port = crate::services::port(&n.ns.services[index]);
            let ask = |path: &str| crate::services::in_ns(n, api::argv(port, path));
            // Tiden rundas till 5 s, så att samma fråga inte körs om i varje bild.
            let now = view::now() / 5 * 5;
            if !self.matt.win.running.is_empty() {
                let path = api::range_path(&self.matt.win.running, now, self.matt.win.minutes);
                let key = format!("matt:{}:{}", self.matt.win.minutes, self.matt.win.running);
                self.live_want(key.clone(), ask(&path), 5_000);
                if let Some(o) = self.live.out.get(&key) {
                    match o.error.clone() {
                        Some(e) => self.matt.win.error = Some(e),
                        None => match api::parse_series(&o.text) {
                            Ok(s) => {
                                self.matt.win.series = s;
                                self.matt.win.error = None;
                            }
                            Err(e) => self.matt.win.error = Some(e),
                        },
                    }
                }
            }
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        let built = self.applied.is_some();
        if let Some(Ask::OpenGrafana) = self.matt.win.show(ctx, &self.topo, built) {
            self.open_grafana(ctx);
        }
    }

    pub(super) fn open_grafana(&mut self, ctx: &egui::Context) {
        let Some((name, addr)) = self.applied.as_ref().and_then(grafana::endpoint) else {
            self.message(
                tr("Grafana"),
                tr("Bygg nätet först. Grafana behöver en IPv4-adress."),
            );
            return;
        };
        let elsewhere = self.applied.as_ref().is_some_and(|t| {
            t.nodes
                .iter()
                .any(|n| n.name == name && n.machine.is_some_and(|m| m != crate::machines::LOCAL))
        });
        if elsewhere {
            self.message(
                tr("Grafana"),
                tr("Grafana körs på en annan dator. Öppna den därifrån."),
            );
            return;
        }
        if let Some((_, node, port)) = &self.matt.forward
            && *node == name
        {
            if let Some(port) = port {
                ctx.open_url(egui::OpenUrl::new_tab(url(*port)));
            }
            return;
        }
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        self.stop_grafana_forward();
        let job = exec.spawn(grafana::forward_argv(&name, addr));
        self.routes.insert(job, Route::Grafana);
        self.matt.forward = Some((job, name, None));
    }

    fn stop_grafana_forward(&mut self) {
        if let Some((job, ..)) = self.matt.forward.take() {
            self.routes.remove(&job);
            if let Some(exec) = self.live_exec() {
                exec.kill(job);
            }
        }
    }

    /// Vidarekopplingen säger vilken port den fick.
    pub(super) fn grafana_line(&mut self, job: JobId, text: &str) {
        let Some(port) = text
            .strip_prefix("port ")
            .and_then(|p| p.trim().parse::<u16>().ok())
        else {
            return;
        };
        if let Some((j, _, p)) = &mut self.matt.forward
            && *j == job
        {
            *p = Some(port);
            self.open_grafana_url = Some(url(port));
            self.event(trf(format!("Grafana finns på {}", url(port))));
        }
    }

    pub(super) fn grafana_exit(&mut self, job: JobId, error: Option<String>) {
        if self.matt.forward.as_ref().is_some_and(|f| f.0 == job) {
            self.matt.forward = None;
            if let Some(e) = error {
                self.message(tr("Grafana"), e);
            }
        }
    }

    /// Körs varje bild: öppnar sidan när porten är känd och stänger
    /// vidarekopplingen när Grafana inte längre är byggt.
    pub(super) fn grafana_tick(&mut self, ctx: &egui::Context) {
        if let Some(u) = self.open_grafana_url.take() {
            ctx.open_url(egui::OpenUrl::new_tab(u));
        }
        let gone = self.matt.forward.as_ref().is_some_and(|f| {
            self.applied
                .as_ref()
                .and_then(grafana::endpoint)
                .is_none_or(|e| e.0 != f.1)
        });
        if gone {
            self.stop_grafana_forward();
        }
    }

    /// Kopierar Grafanas slumpade adminlösenord till urklipp.
    pub(super) fn copy_grafana_password(&mut self, ctx: &egui::Context, node: &str) {
        let Some(exec) = self.live_exec() else {
            return;
        };
        let out = exec.run_blocking(
            vec!["cat".into(), grafana::password_file(node)],
            Duration::from_secs(5),
        );
        if out.code == Some(0) && !out.stdout.trim().is_empty() {
            ctx.copy_text(out.stdout.trim().to_string());
            self.event(tr("Grafanas adminlösenord kopierades (användaren admin)."));
        } else {
            self.message(
                tr("Grafana"),
                tr("Lösenordet gick inte att läsa. Är nätet byggt?"),
            );
        }
    }
}
