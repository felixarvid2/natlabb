//! AI-styrning, del två: ändringar som användaren godkänner, och läsande
//! förfrågningar (tabeller, vägspårning, felsökning).

use super::*;
use crate::control::{self, Edit, Pending, Request, Response};
use crate::i18n::{tr, trf, trl};
use crate::inspect::{self, LiveState};
use crate::pathtrace;

pub(super) struct Approval {
    /// `None` när förslaget kommer från Felsök-fönstret (ingen AI väntar på svar).
    pending: Option<Pending>,
    edits: Vec<Edit>,
    reason: String,
    lines: Vec<String>,
    /// En ögonblicksbild att återställa i stället för ändringar.
    restore: Option<String>,
    /// En importerad ritning att byta till.
    import: Option<Box<crate::import::Import>>,
}

fn reply(p: Option<Pending>, r: Response) {
    if let Some(p) = p {
        p.reply(r);
    }
}

fn resp(ok: bool, message: impl Into<String>) -> Response {
    Response {
        ok,
        message: message.into(),
        data: serde_json::Value::Null,
    }
}

impl App {
    /// Loggar att AI:n läste något (visas i fliken Logg).
    pub(super) fn ai_log_read(&mut self, what: &str) {
        self.bottom
            .push_log(trf(format!("AI läste: {what}")), LogStatus::Info);
    }

    /// Ändringar från AI:n: visa dem och vänta på ett svar, om inte användaren
    /// har bett om att slippa fråga.
    pub(super) fn ai_propose(&mut self, p: Pending, edits: Vec<Edit>, reason: String) {
        // Prova på en kopia: ger beskrivningarna och fångar fel innan användaren frågas.
        let mut t = self.topo.clone();
        let mut lines = Vec::new();
        for (i, e) in edits.iter().enumerate() {
            match control::apply_edit(&mut t, e) {
                Ok(d) => lines.push(d),
                Err(er) => {
                    p.reply(resp(
                        false,
                        trf(format!("Ändring {} misslyckades: {er:#}. Inget ändrades.", i + 1)),
                    ));
                    return;
                }
            }
        }
        if self.prefs.ai_auto_apply && self.samtid_ai_unasked() {
            self.ai_apply(Some(p), edits, lines, &reason, true);
            return;
        }
        self.feat_event_ai_waiting();
        self.ai.approvals.push_back(Approval {
            pending: Some(p),
            edits,
            reason,
            lines,
            restore: None,
            import: None,
        });
    }

    /// Ett förslag från Felsök-fönstret: samma godkännandedialog, ingen AI som väntar.
    pub(super) fn propose_fix(&mut self, edits: Vec<Edit>, reason: String) {
        let mut t = self.topo.clone();
        let mut lines = Vec::new();
        for e in &edits {
            match control::apply_edit(&mut t, e) {
                Ok(d) => lines.push(d),
                Err(er) => {
                    self.toast(trf(format!("Åtgärden går inte att göra: {er:#}")));
                    return;
                }
            }
        }
        self.ai.approvals.push_back(Approval {
            pending: None,
            edits,
            reason,
            lines,
            restore: None,
            import: None,
        });
    }

    /// En AI vill ersätta ritningen med inställningar från andra enheter. Utifrån: användaren
    /// godkänner, och inget byggs förrän hen har tittat.
    pub(super) fn config_request(&mut self, p: Pending) {
        let Request::ImportConfig { configs, vendor } = p.request.clone() else {
            return;
        };
        if self.acad.win.exam_active() {
            return p.reply(resp(false, tr("Avsluta eller avbryt provet först.")));
        }
        let files: Vec<(String, String)> = configs.into_iter().map(|c| (c.name, c.config)).collect();
        let vendor = crate::import::Vendor::from_name(&vendor);
        let import = match crate::import::import_as(&files, vendor) {
            Ok(i) => i,
            Err(e) => return p.reply(resp(false, format!("{e:#}"))),
        };
        // Assistenten har redan frågat i panelen.
        let unasked = self.prefs.ai_auto_apply && self.samtid_ai_unasked();
        if !matches!(p.origin, control::Origin::External(_)) || unasked {
            let r = self.import_apply(import);
            return p.reply(r);
        }
        self.feat_event_ai_waiting();
        let mut lines = vec![trf(format!(
            "{} enheter och {} kablar ersätter ritningen",
            import.topo.nodes.len(),
            import.topo.links.len()
        ))];
        lines.extend(import.report.lines());
        self.ai.approvals.push_back(Approval {
            pending: Some(p),
            edits: Vec::new(),
            reason: tr("Importera konfiguration.").into(),
            lines,
            restore: None,
            import: Some(Box::new(import)),
        });
    }

    fn import_apply(&mut self, i: crate::import::Import) -> Response {
        if self.mode == Mode::Direct {
            self.mode = Mode::Manual;
            self.pending_since = None;
        }
        let report = i.report.lines();
        let data = serde_json::to_value(&i.topo).unwrap_or_default();
        self.topo = i.topo;
        self.feat.from_ai = true;
        self.last_edit = None;
        self.want_fit = true;
        self.canvas.selection = Selection::None;
        for line in &report {
            self.bottom
                .push_log(trf(format!("Import: {line}")), LogStatus::Info);
        }
        Response {
            ok: true,
            message: trf(format!(
                "Ritningen är importerad och kan ångras. Direktbygget är avslaget.\n{}",
                report.join("\n")
            )),
            data,
        }
    }

    /// En extern AI vill återställa en ögonblicksbild: användaren får godkänna.
    pub(super) fn ai_ask_restore(&mut self, p: Pending, name: String, lines: Vec<String>) {
        self.feat_event_ai_waiting();
        self.ai.approvals.push_back(Approval {
            pending: Some(p),
            edits: Vec::new(),
            reason: trf(format!("Återställ ritningen till ögonblicksbilden \"{name}\".")),
            lines,
            restore: Some(name),
            import: None,
        });
    }

    fn feat_event_ai_waiting(&mut self) {
        self.toast(tr("AI vill ändra nätet. Godkänn eller neka i rutan."));
    }

    /// Gör ändringarna som ett ångra-steg och svarar.
    fn ai_apply(
        &mut self,
        p: Option<Pending>,
        edits: Vec<Edit>,
        lines: Vec<String>,
        reason: &str,
        auto: bool,
    ) {
        let mut t = self.topo.clone();
        for e in &edits {
            if let Err(er) = control::apply_edit(&mut t, e) {
                reply(
                    p,
                    resp(false, trf(format!("Ändringen gick inte längre att göra: {er:#}"))),
                );
                return;
            }
        }
        self.topo = t;
        self.feat.from_ai = true;
        self.last_edit = None;
        self.want_fit = true;
        if !reason.is_empty() {
            self.bottom
                .push_log(trf(format!("AI: {reason}")), LogStatus::Info);
        }
        for d in &lines {
            self.bottom.push_log(trf(format!("AI: {d}")), LogStatus::Info);
        }
        if let Some(d) = lines.first() {
            self.toast(trf(format!("AI: {d}")));
            self.event(trf(format!("AI: {d}")));
        }
        let note = if self.mode == Mode::Direct {
            tr("Ritningen byggs automatiskt.")
        } else {
            tr("Tryck på Bygg för att bygga.")
        };
        let who = if auto { "" } else { tr("Användaren godkände. ") };
        reply(p, resp(true, format!("{who}{} {note}", lines.join("; "))));
    }

    /// Dialogen "AI vill ändra nätet".
    pub(super) fn ai_windows(&mut self, ctx: &egui::Context) {
        let Some(a) = self.ai.approvals.front() else {
            return;
        };
        let mut decision = None;
        let title = if a.pending.is_some() {
            tr("AI vill ändra nätet")
        } else {
            tr("Godkänn åtgärden")
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(520.0);
                if !a.reason.is_empty() {
                    ui.label(RichText::new(tr("Därför:")).strong());
                    ui.label(&a.reason);
                    ui.add_space(6.0);
                }
                ui.label(RichText::new(trf(format!("{} ändring(ar):", a.lines.len()))).strong());
                egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    for l in &a.lines {
                        ui.label(format!("• {}", trl(l)));
                    }
                });
                ui.add_space(4.0);
                ui.weak(tr(
                    "Inget ändras förrän du godkänner. Du kan ångra med Ctrl+Z efteråt.",
                ));
                if self.ai.approvals.len() > 1 {
                    ui.weak(trf(format!("{} fler väntar.", self.ai.approvals.len() - 1)));
                }
                ui.horizontal(|ui| {
                    if ui.button(tr("Godkänn")).clicked() {
                        decision = Some(true);
                    }
                    if ui.button(tr("Neka")).clicked() {
                        decision = Some(false);
                    }
                });
            });
        if let Some(ok) = decision
            && let Some(mut a) = self.ai.approvals.pop_front()
        {
            if ok && let Some(import) = a.import.take() {
                let r = self.import_apply(*import);
                reply(a.pending, r);
            } else if ok && let Some(name) = &a.restore {
                reply(a.pending, self.snapshot_restore_reply(name));
            } else if ok {
                self.ai_apply(a.pending, a.edits, a.lines, &a.reason, false);
            } else {
                self.bottom
                    .push_log(tr("AI föreslog ändringar. Du sa nej.").into(), LogStatus::Info);
                reply(a.pending, resp(false, tr("Användaren sa nej")));
            }
        }
    }

    /// Avläsningar (routing, MAC, ARP) och vägspårning på en tråd.
    pub(super) fn ai_read(&mut self, p: Pending) {
        let applied = self.applied.clone();
        let exec = self.live_exec();
        let topo = self.topo.clone();
        let built = applied.as_ref().is_some_and(|a| direct::same_net(a, &topo));
        let req = p.request.clone();
        let log = match &req {
            Request::Routes { device } => trf(format!("routingtabellen i {device}")),
            Request::Flows { .. } => tr("flödena").into(),
            Request::ZeroTrust {} => tr("åtkomstgatewayen").into(),
            Request::Waf {} | Request::WafProbe { .. } => tr("webbrandväggen").into(),
            Request::DnsAttempts {} => tr("DNS-reglerna").into(),
            Request::ZeroTrustProbe { user, app, .. } => trf(format!("åtkomsten för {user} till {app}")),
            Request::Siem { .. } => tr("SIEM:ets händelser").into(),
            Request::Test { .. } => tr("labbtesterna").into(),
            Request::Metrics { .. } => tr("mätvärdena").into(),
            Request::Netbox { .. } => tr("NetBox").into(),
            Request::AddressPlan { .. } => tr("adressplanen").into(),
            Request::WhatIf { .. } => tr("vad som händer om något försvinner").into(),
            Request::MacTable { device } => trf(format!("MAC-tabellen i {device}")),
            Request::Neighbors { device } => trf(format!("ARP-tabellen i {device}")),
            Request::Trace { from, to } => trf(format!("vägen från {from} till {to}")),
            Request::Troubleshoot { device } => trf(format!(
                "felsökning ({})",
                device.as_deref().unwrap_or(tr("hela nätet"))
            )),
            _ => String::new(),
        };
        self.ai_log_read(&log);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let r = ai_read_blocking(&req, &topo, applied.as_ref(), exec.as_ref(), built);
            let _ = tx.send(r);
        });
        self.feat.diag.push((rx, p));
    }
}

fn runner(exec: &crate::exec::Executor) -> impl Fn(&[String]) -> anyhow::Result<String> + '_ {
    move |argv: &[String]| {
        let o = exec.run_blocking(argv.to_vec(), Duration::from_secs(10));
        if o.ok() {
            Ok(o.stdout)
        } else {
            Err(anyhow::anyhow!("{}", o.stderr.trim()))
        }
    }
}

/// Läser av det byggda nätet (om det finns och stämmer med ritningen).
pub(super) fn live_state(
    topo: &Topology,
    applied: Option<&Topology>,
    exec: Option<&crate::exec::Executor>,
) -> Option<LiveState> {
    let (a, e) = (applied?, exec?);
    if !direct::same_net(a, topo) {
        return None;
    }
    Some(inspect::collect(topo, &runner(e)))
}

fn node_by_name<'a>(t: &'a Topology, name: &str) -> Option<&'a crate::model::Node> {
    t.nodes.iter().find(|n| n.name == name)
}

fn ai_read_blocking(
    req: &Request,
    topo: &Topology,
    applied: Option<&Topology>,
    exec: Option<&crate::exec::Executor>,
    built: bool,
) -> Response {
    let table = |device: &str, what: u8| -> Response {
        let (Some(a), Some(e)) = (applied, exec) else {
            return resp(
                false,
                tr("Nätet är inte byggt (eller inte anslutet). Bygg det först."),
            );
        };
        let Some(n) = node_by_name(a, device) else {
            return resp(
                false,
                trf(format!("Enheten {device} finns inte i det byggda nätet.")),
            );
        };
        let ns = a.node_ns(n.id);
        let run = runner(e);
        match what {
            0 => run(&inspect::routes_argv(ns.as_deref()))
                .and_then(|o| inspect::parse_routes(&o))
                .map(|mut r| {
                    crate::vrf::label_routes(Some(n), &mut r);
                    r
                })
                .map(|r| Response {
                    ok: true,
                    message: trf(format!("{} rutter i {device}.", r.len())),
                    data: control::routes_json(&r),
                }),
            1 => {
                if !n.kind.is_switch() {
                    return resp(false, trf(format!("{device} är ingen switch.")));
                }
                run(&inspect::fdb_argv(n))
                    .and_then(|o| inspect::parse_fdb(n, &o))
                    .map(|r| {
                        let mut message = trf(format!("{} adresser i {device}.", r.len()));
                        if crate::snoop::guard(n).ipv4 {
                            message.push_str(&match run(&crate::snoop::show_argv(n.id)) {
                                Ok(o) => crate::snoop::bindings_text(&crate::snoop::parse_show(&o)),
                                Err(e) => trf(format!("\nDHCP snooping: bindningarna kan inte läsas: {e:#}")),
                            });
                        }
                        Response {
                            ok: true,
                            message,
                            data: control::fdb_json(&r),
                        }
                    })
            }
            _ => run(&inspect::neigh_argv(ns.as_deref()))
                .and_then(|o| inspect::parse_neigh(&o))
                .map(|r| Response {
                    ok: true,
                    message: trf(format!("{} grannar i {device}.", r.len())),
                    data: control::neigh_json(&r),
                }),
        }
        .unwrap_or_else(|e| resp(false, format!("{e:#}")))
    };
    match req {
        Request::Routes { device } => table(device, 0),
        Request::Flows { node, minutes } => flows(topo, applied, exec, node.as_deref(), *minutes),
        Request::ZeroTrust {} => zero_trust(topo, applied, exec),
        Request::Waf {} => waf(topo, applied, exec),
        Request::DnsAttempts {} => dns_attempts(topo, applied, exec),
        Request::WafProbe { from } => {
            let (Some(_), Some(exec)) = (applied, exec) else {
                return resp(false, tr("Nätet är inte byggt än."));
            };
            let run = |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            match crate::waf::probe(topo, None, from.as_deref(), &run) {
                Ok(p) => Response {
                    ok: true,
                    message: p
                        .iter()
                        .map(|p| trl(&p.line()).into_owned())
                        .collect::<Vec<_>>()
                        .join("\n"),
                    data: serde_json::to_value(&p).unwrap_or_default(),
                },
                Err(e) => resp(false, trl(&e).into_owned()),
            }
        }
        Request::ZeroTrustProbe { user, app, device } => {
            let (Some(_), Some(exec)) = (applied, exec) else {
                return resp(false, tr("Nätet är inte byggt än."));
            };
            let run = |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            match crate::zerotrust::probe(
                topo,
                user,
                device.as_deref(),
                app,
                Some(crate::zerotrust::hour_now()),
                &run,
            ) {
                Ok(p) => Response {
                    ok: true,
                    message: trl(&p.line()).into_owned(),
                    data: serde_json::to_value(&p).unwrap_or_default(),
                },
                Err(e) => resp(false, trl(&e).into_owned()),
            }
        }
        Request::Siem {
            search,
            minutes,
            device,
        } => siem(topo, applied, exec, search, *minutes, device),
        Request::Test { drawing_only, only } => {
            labbtest_feat::ai_reply(topo, applied, exec, *drawing_only, only.as_deref())
        }
        Request::Metrics { query, minutes } => metrics(applied, exec, query.as_deref(), *minutes),
        Request::Netbox { action, site, prefix } => crate::netbox::ai_reply(
            &crate::netbox::Store::default(),
            topo,
            action,
            site.as_deref(),
            prefix.as_deref(),
        ),
        Request::AddressPlan {
            nat,
            lank31,
            gateway_sist,
        } => crate::adressplan::mcp_reply(topo, nat, *lank31, *gateway_sist),
        Request::WhatIf { utan, svaga_punkter } => crate::vadhanderom::mcp_reply(topo, utan, *svaga_punkter),
        Request::MacTable { device } => table(device, 1),
        Request::Neighbors { device } => table(device, 2),
        Request::Trace { from, to } => {
            let Some(f) = node_by_name(topo, from) else {
                return resp(false, trf(format!("Enheten {from} finns inte.")));
            };
            let live = live_state(topo, applied, exec);
            match pathtrace::trace(topo, f.id, to, live.as_ref()) {
                Ok(t) => {
                    let mut r = Response {
                        ok: true,
                        message: pathtrace::report(topo, &t),
                        data: control::trace_json(topo, &t),
                    };
                    if live.is_none() {
                        r.message.push_str("\n(Nätet är inte byggt eller skiljer sig från ritningen, så vägen följdes bara i ritningen.)");
                    }
                    r
                }
                Err(e) => resp(false, format!("{e:#}")),
            }
        }
        Request::Troubleshoot { device } => {
            let live = live_state(topo, applied, exec);
            let mut f = pathtrace::troubleshoot(topo, live.as_ref());
            if let Some(d) = device {
                match node_by_name(topo, d) {
                    Some(n) => f.retain(|x| x.node == Some(n.id)),
                    None => return resp(false, trf(format!("Enheten {d} finns inte."))),
                }
            }
            let _ = built;
            Response {
                ok: true,
                message: pathtrace::report_findings(topo, &f),
                data: serde_json::Value::Array(f.iter().map(|x| control::finding_json(topo, x)).collect()),
            }
        }
        _ => resp(false, tr("Okänd förfrågan.")),
    }
}

/// Webbrandväggens händelser och statistik, för `natlabb_waf`.
fn waf(topo: &Topology, applied: Option<&Topology>, exec: Option<&Executor>) -> Response {
    let (Some(_), Some(exec)) = (applied, exec) else {
        return resp(false, tr("Nätet är inte byggt än."));
    };
    let run = |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
        exec.run_cancellable(argv.to_vec(), timeout, cancel)
    };
    match crate::waf::read_events(topo, 100, &run) {
        Ok(events) => Response {
            ok: true,
            message: events
                .iter()
                .map(|e| trl(&e.line()).into_owned())
                .collect::<Vec<_>>()
                .join("\n"),
            data: serde_json::json!({"events": events, "stats": crate::waf::stats(&events)}),
        },
        Err(e) => resp(false, trl(&e).into_owned()),
    }
}

/// Vem som försökt gå förbi DNS-reglerna, för `natlabb_dns_attempts`.
fn dns_attempts(topo: &Topology, applied: Option<&Topology>, exec: Option<&Executor>) -> Response {
    let (Some(_), Some(exec)) = (applied, exec) else {
        return resp(false, tr("Nätet är inte byggt än."));
    };
    let run = |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
        exec.run_cancellable(argv.to_vec(), timeout, cancel)
    };
    match crate::kryptdns::read_attempts(topo, &run) {
        Ok(found) => Response {
            ok: true,
            message: found
                .iter()
                .map(|(r, a)| format!("{r}: {}", trl(&a.line())))
                .collect::<Vec<_>>()
                .join("\n"),
            data: serde_json::json!(
                found
                    .iter()
                    .map(|(r, a)| serde_json::json!({"router": r, "client": a.client, "kind": a.kind, "packets": a.packets}))
                    .collect::<Vec<_>>()
            ),
        },
        Err(e) => resp(false, trl(&e).into_owned()),
    }
}

/// Matrisen och gatewayens beslut, för `natlabb_zero_trust`.
fn zero_trust(topo: &Topology, applied: Option<&Topology>, exec: Option<&Executor>) -> Response {
    let run = exec.filter(|_| applied.is_some()).map(|exec| {
        move |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
            exec.run_cancellable(argv.to_vec(), timeout, cancel)
        }
    });
    let log = run.as_ref().map(|r| crate::zerotrust::read_log(topo, 200, r));
    match crate::zerotrust::overview(topo, log, Some(crate::zerotrust::hour_now())) {
        Ok(o) => Response {
            ok: true,
            message: o
                .lines()
                .iter()
                .map(|l| trl(l).into_owned())
                .collect::<Vec<_>>()
                .join("\n"),
            data: serde_json::to_value(&o).unwrap_or_default(),
        },
        Err(e) => resp(false, trl(&e).into_owned()),
    }
}

/// Flödena ur insamlaren, för `natlabb_flows`.
fn siem(
    topo: &Topology,
    applied: Option<&Topology>,
    exec: Option<&Executor>,
    search: &Option<String>,
    minutes: Option<u32>,
    device: &Option<String>,
) -> Response {
    let (Some(_), Some(exec)) = (applied, exec) else {
        return resp(false, tr("Nätet är inte byggt än."));
    };
    let run = |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
        exec.run_cancellable(argv.to_vec(), timeout, cancel)
    };
    match crate::siem::read(topo, &run) {
        Ok((state, name)) => {
            let filter = crate::siem::view::Filter {
                minutes: minutes.unwrap_or(0),
                device: device.clone().unwrap_or_default(),
                text: search.clone().unwrap_or_default(),
                ..Default::default()
            };
            let report = crate::siem::view::report(topo, &state, &name, &filter, 100);
            let mut lines = vec![crate::siem::view::UNTRUSTED.to_string()];
            lines.extend(crate::siem::view::lines(&report, false));
            Response {
                ok: true,
                message: lines.join("\n"),
                data: serde_json::to_value(report).unwrap_or_default(),
            }
        }
        Err(e) => resp(false, e),
    }
}

fn flows(
    topo: &Topology,
    applied: Option<&Topology>,
    exec: Option<&Executor>,
    node: Option<&str>,
    minutes: Option<u32>,
) -> Response {
    let (Some(_), Some(exec)) = (applied, exec) else {
        return resp(false, tr("Nätet är inte byggt än."));
    };
    let node = match node {
        Some(name) => match node_by_name(topo, name) {
            Some(n) => Some(n.id),
            None => return resp(false, trf(format!("Enheten {name} finns inte."))),
        },
        None => None,
    };
    let run = |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
        exec.run_cancellable(argv.to_vec(), timeout, cancel)
    };
    match crate::flode::read(topo, &run) {
        Ok((s, _)) => {
            let filter = crate::flode::view::Filter {
                minutes: minutes.unwrap_or(5),
                node,
                exporter: None,
            };
            let summary = crate::flode::view::summarize(topo, &s, filter);
            Response {
                ok: true,
                message: crate::flode::view::lines(&summary).join("\n"),
                data: serde_json::to_value(&summary).unwrap_or_default(),
            }
        }
        Err(e) => resp(false, e),
    }
}

/// Mätvärdena ur Prometheus, för `natlabb_metrics`.
fn metrics(
    applied: Option<&Topology>,
    exec: Option<&Executor>,
    query: Option<&str>,
    minutes: Option<u32>,
) -> Response {
    let (Some(built), Some(exec)) = (applied, exec) else {
        return resp(false, tr("Nätet är inte byggt än."));
    };
    let run = |argv: Vec<String>| {
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let o = exec.run_cancellable(argv, std::time::Duration::from_secs(20), &cancel);
        if o.code == Some(0) {
            Ok(o.stdout)
        } else {
            Err(o.stderr.trim().to_string())
        }
    };
    match crate::matvarden::view::read(built, query, minutes, &run) {
        Ok(a) => Response {
            ok: true,
            message: crate::matvarden::view::lines(&a).join("\n"),
            data: serde_json::to_value(&a).unwrap_or_default(),
        },
        Err(e) => resp(false, e),
    }
}

#[derive(Default)]
pub(super) struct AiState {
    pub approvals: std::collections::VecDeque<Approval>,
}
