//! Översätter åtgärder från panelerna (ritytan, inspektören, nedre fliken) till ändringar
//! av tillståndet och till jobb.

use super::*;

impl App {
    pub(super) fn canvas_actions(&mut self, actions: Vec<CanvasAction>) {
        for a in actions {
            if self.samtid_guest() && !matches!(a, CanvasAction::Changed) {
                self.samtid_deny();
                continue;
            }
            match a {
                CanvasAction::Changed => {}
                CanvasAction::OpenConsole(n) => {
                    self.bottom.open_console(&self.topo, n);
                }
                CanvasAction::OpenTerminal(n) => self.open_terminal(n),
                CanvasAction::Kommandorad(n) => self.term.win.open(n),
                CanvasAction::ContainerConsole(n) => self.ct_console(n),
                CanvasAction::ContainerLogs(n) => self.ct_logs(n),
                CanvasAction::Capture { link, at } => self.open_capture(link, at),
                CanvasAction::Wireshark { link, at } => self.open_wireshark(link, Some(at)),
                CanvasAction::CapturePcap { link, at } => self.capture_pcap_dialog(link, Some(at)),
                CanvasAction::StartVm(n) => self.vm_start(n, None),
                CanvasAction::FollowPath(n) => self.open_trace_from(n),
                CanvasAction::Speedtest(n) => self.speed.win.open_from(Some(n)),
                CanvasAction::AnimatePing(n) => self.open_flow_from(n),
                CanvasAction::AskAi(n) => {
                    if let Some(name) = self.topo.node(n).map(|n| n.name.clone()) {
                        self.ask_ai(&trf(format!(
                            "Förklara enheten {name} och kontrollera att den är rätt inställd."
                        )));
                    }
                }
                CanvasAction::Faulttest(f) => self.ft.open_with(Some(f)),
                CanvasAction::WhatIf(i) => self.whatif.open_with(&self.topo, i),
                CanvasAction::Ping(n) => {
                    self.ping = Some(PingDlg {
                        node: n,
                        dest: String::new(),
                        count: 4,
                        size: 56,
                        nofrag: false,
                    });
                }
            }
        }
    }

    /// Provar en inloggning i domänen på en egen tråd och skriver resultatet
    /// i egui:s minne, där panelen läser det.
    fn ad_login(&mut self, ctx: &egui::Context, client: String, user: String, password: String) {
        let id = crate::gui::inspector::ad_section::login_id(&client);
        let say = |text: &str| ctx.data_mut(|m| m.insert_temp(id, text.to_string()));
        let Some(applied) = self.applied.clone() else {
            {
                say("Nätet är inte byggt.");
                return;
            }
        };
        let Some(exec) = self.live_exec() else {
            {
                say("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.");
                return;
            }
        };
        say("Provar...");
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let run = |argv: &[String], timeout, cancel: &std::sync::atomic::AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            let line = match crate::ad::login(&applied, &client, &user, &password, &run) {
                Ok(l) => l.line(),
                Err(e) => e,
            };
            ctx.data_mut(|m| m.insert_temp(id, line));
            ctx.request_repaint();
        });
    }

    pub(super) fn inspector_actions(&mut self, ctx: &egui::Context, actions: Vec<InspectorAction>) {
        for a in actions {
            if self.samtid_guest()
                && !matches!(
                    a,
                    InspectorAction::SelectLink(_)
                        | InspectorAction::RemoveLink(_)
                        | InspectorAction::RemoveNode(_)
                        | InspectorAction::Notice(_)
                )
            {
                // Avläsningar begärs varje bild: tyst.
                if !matches!(a, InspectorAction::Read { .. }) {
                    self.samtid_deny();
                }
                continue;
            }
            match a {
                InspectorAction::OpenOverview => self.ov.panel.open = true,
                InspectorAction::OpenZeroTrust => self.zt.win.open = true,
                InspectorAction::AdLogin {
                    client,
                    user,
                    password,
                } => self.ad_login(ctx, client, user, password),
                InspectorAction::OpenAudit => self.ssh.audit_open = true,
                InspectorAction::OpenWaf => self.waf.open = true,
                InspectorAction::Kommandorad(n) => self.term.win.open(n),
                InspectorAction::Telefoni(n) => self.voip_open(Some(n)),
                InspectorAction::OpenIot => self.iot_open(),
                InspectorAction::OpenModbus => self.modbus_open(),
                InspectorAction::StartVm(n) => self.vm_start(n, None),
                InspectorAction::DownloadImage(i) => self.start_img_download(&i),
                InspectorAction::StopVm(n) => self.vm_stop(n),
                InspectorAction::ResetDisk(n) => self.feat.confirm_reset = Some(n),
                InspectorAction::Read { key, argv, every_ms } => self.live_want(key, argv, every_ms),
                InspectorAction::OpenKubernetes => self.k8s.open = true,
                InspectorAction::OpenMetrics => self.matt.win.open = true,
                InspectorAction::OpenGrafana => self.open_grafana(ctx),
                InspectorAction::GrafanaPassword(n) => self.copy_grafana_password(ctx, &n),
                InspectorAction::OpenSdwan => self.sdwan.open = true,
                InspectorAction::OpenPortal => self.portal.open = true,
                InspectorAction::OpenSiem => self.siem.win.open = true,
                InspectorAction::OpenWireshark { link, node } => self.open_wireshark(link, node),
                InspectorAction::CaptureCable { link, node } => self.open_wireshark_cable(link, node),
                InspectorAction::CapturePcap { link, node } => self.capture_pcap_dialog(link, node),
                InspectorAction::ContainerStart(n) => self.ct_start(n),
                InspectorAction::ContainerStop(n) => self.ct_stop(n),
                InspectorAction::ContainerLogs(n) => self.ct_logs(n),
                InspectorAction::ContainerConsole(n) => self.ct_console(n),
                InspectorAction::ContainerWindow => self.ct_open_window(),
                InspectorAction::DataClear { node, index } => self.feat.confirm_clear = Some((node, index)),
                InspectorAction::ServiceRestart { node, index } => self.service_restart(node, index),
                InspectorAction::PortSecurityReset { node, ifname } => self.port_security_reset(node, ifname),
                InspectorAction::Run { what, argv } => self.run_once(what, argv),
                InspectorAction::AzureOpenWindow => self.az.win.open = true,
                InspectorAction::AzureRefreshVms => self.az_refresh_vms(),
                InspectorAction::AzureConnect(n) => self.az_connect(n),
                InspectorAction::AzureDisconnect(n) => self.az_disconnect(n),
                InspectorAction::AzureStartVm(n) => self.az_start_vm(n),
                InspectorAction::AzureStopVm(n) => self.az_stop_vm(n),
                InspectorAction::AzureInstallWg => self.az_install_wg(),
                InspectorAction::AwsOpenWindow => self.aw.win.open = true,
                InspectorAction::AwsRefresh => self.aw.win.refresh(),
                InspectorAction::AwsConnect(n) => self.aws_connect(n),
                InspectorAction::AwsDisconnect(n) => self.az_disconnect(n),
                InspectorAction::AwsStart(n) => self.aws_start(n),
                InspectorAction::AwsStop(n) => self.aws_stop(n),
                InspectorAction::OpenUrl(u) => ctx.open_url(egui::OpenUrl::new_tab(u)),
                InspectorAction::VmWrite(n) => self.vm_write(n),
                InspectorAction::VmStatus(n) => self.vm_status(n),
                InspectorAction::InstallQemu => {
                    let pk = self.qemu_packages();
                    self.install_deps(pk);
                }
                InspectorAction::SelectLink(l) => {
                    self.canvas.selection = Selection::Link(l);
                }
                InspectorAction::RemoveLink(l) => {
                    self.topo.remove_link(l);
                    self.canvas.selection = Selection::None;
                }
                InspectorAction::RemoveNode(n) => {
                    self.topo.remove_node(n);
                    self.canvas.selection = Selection::None;
                }
                InspectorAction::Copy { text, what } => {
                    ctx.copy_text(text);
                    self.toast(trf(format!("Kopierade {what}.")));
                }
                InspectorAction::Notice(t) => self.toast(t),
            }
        }
    }

    pub(super) fn bottom_actions(&mut self, actions: Vec<BottomAction>) {
        for a in actions {
            if self.samtid_guest() && !matches!(a, BottomAction::Select(_)) {
                self.samtid_deny();
                continue;
            }
            match a {
                BottomAction::RunConsole { console, input } => self.run_console(console, input),
                BottomAction::CancelConsole(id) => {
                    if let Some(j) = self.bottom.console_mut(id).and_then(|c| c.job) {
                        self.stop_job(j);
                    }
                }
                BottomAction::CloseConsole(id) => {
                    if let Some(j) = self.bottom.console_mut(id).and_then(|c| c.job) {
                        self.stop_job(j);
                        self.routes.remove(&j);
                    }
                    self.bottom.consoles.retain(|c| c.id != id);
                }
                BottomAction::StartCapture(id) => self.start_capture(id),
                BottomAction::OpenWireshark(id) => {
                    let pt = self
                        .bottom
                        .capture_mut(id)
                        .and_then(|c| c.point.map(|p| (p, c.filter.clone())));
                    if let Some(((link, node), f)) = pt {
                        self.open_wireshark_filter(link, node, &f);
                    }
                }
                BottomAction::StopCapture(id) => {
                    if let Some(j) = self.bottom.capture_mut(id).and_then(|c| c.job.take()) {
                        self.stop_job(j);
                        self.routes.remove(&j);
                        if let Some(c) = self.bottom.capture_mut(id) {
                            c.print(tr("[stoppad]"));
                        }
                    }
                }
                BottomAction::CloseCapture(id) => {
                    if let Some(j) = self.bottom.capture_mut(id).and_then(|c| c.job) {
                        self.stop_job(j);
                        self.routes.remove(&j);
                    }
                    self.bottom.captures.retain(|c| c.id != id);
                }
                BottomAction::CancelScript => {
                    if let Some(j) = self.script_job {
                        self.stop_job(j);
                    }
                }
                BottomAction::SendInput { console, text } => self.send_input(console, text),
                BottomAction::LoadFromComputer => self.load_from_computer(),
                BottomAction::Select(s) => self.canvas.selection = s,
            }
        }
    }
}
