//! Azure-fönstret: logga in med `az`, se sina VM:ar och lägg till en i ritningen.
//!
//! Alla anrop till `az` tar sekunder och körs i bakgrundstrådar. Resultaten
//! kommer tillbaka över en kanal och läggs in i tillståndet (`apply`), så
//! gränssnittet blockerar aldrig.

use crate::deps::Packages;
use crate::i18n::{tr, trf, trl};
use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui::{self, Align2, Color32, RichText, Sense, vec2};

use crate::azure::{self, Account, AzVm, LoginJob, LoginState, Subscription};
use crate::model::AzureConfig;

/// Det fönstret ber appen göra.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum AzureAction {
    /// Lägg en Azure-nod för den här VM:en i ritningen (och fyll i dess `AzureConfig`).
    AddToDrawing { vm: AzVm, subscription: String },
    /// Installera Azure CLI som root (`azure::install_argv()`).
    InstallAz,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Vi vet inte än om az finns och om någon är inloggad.
    Checking,
    Missing,
    LoggedOut,
    LoggedIn,
}

/// Svar från bakgrundstrådarna.
enum Msg {
    Missing,
    Checked(Result<Option<Account>, String>),
    Subs(Result<Vec<Subscription>, String>),
    Vms(Result<Vec<AzVm>, String>),
    VmAction {
        key: String,
        what: &'static str,
        res: Result<(), String>,
    },
    LoggedOut(Result<(), String>),
}

enum Intent {
    Login,
    CancelLogin,
    Logout,
    Refresh,
    Recheck,
    SetSub(String),
    Start(AzVm),
    AskStop(String),
    ConfirmStop(AzVm),
    CancelStop,
    Add(AzVm),
    Install,
}

pub struct AzureWindow {
    pub open: bool,
    stage: Stage,
    started: bool,
    account: Option<Account>,
    subs: Vec<Subscription>,
    vms: Vec<AzVm>,
    vms_loaded: bool,
    error: Option<String>,
    /// Antal bakgrundstrådar som inte svarat än.
    busy: usize,
    /// VM:ar (`grupp/namn`) som startas eller stoppas just nu.
    pending: HashSet<String>,
    confirm_stop: Option<String>,
    login: Option<LoginJob>,
    login_state: LoginState,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    ctx: Option<egui::Context>,
    help: String,
}

fn key(vm: &AzVm) -> String {
    format!("{}/{}", vm.resource_group, vm.name)
}

impl Default for AzureWindow {
    fn default() -> Self {
        AzureWindow::new()
    }
}

impl AzureWindow {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        AzureWindow {
            open: false,
            stage: Stage::Checking,
            started: false,
            account: None,
            subs: Vec::new(),
            vms: Vec::new(),
            vms_loaded: false,
            error: None,
            busy: 0,
            pending: HashSet::new(),
            confirm_stop: None,
            login: None,
            login_state: LoginState::Starting,
            tx,
            rx,
            ctx: None,
            help: String::new(),
        }
    }

    /// Senast hämtade VM:ar (tom innan någon är inloggad).
    pub fn vms(&self) -> &[AzVm] {
        &self.vms
    }

    /// Inloggat konto (används av testerna; appen läser `azure::account()` själv).
    #[cfg(test)]
    pub fn account(&self) -> Option<&Account> {
        self.account.as_ref()
    }

    /// Hämtar VM:ar (och prenumerationer) på nytt, eller kontrollerar inloggningen
    /// om den inte är klar. Går snabbt tillbaka; svaret kommer i bakgrunden.
    pub fn refresh(&mut self) {
        if self.stage == Stage::LoggedIn {
            self.load_all();
        } else {
            self.check();
        }
    }

    fn spawn(&mut self, f: impl FnOnce() -> Msg + Send + 'static) {
        self.busy += 1;
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let m = f();
            let _ = tx.send(m);
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn check(&mut self) {
        self.started = true;
        self.stage = Stage::Checking;
        self.spawn(|| {
            if !azure::installed() {
                return Msg::Missing;
            }
            Msg::Checked(azure::account().map_err(|e| format!("{e:#}")))
        });
    }

    fn load_all(&mut self) {
        let sub = self
            .account
            .as_ref()
            .map(|a| a.subscription_id.clone())
            .unwrap_or_default();
        self.spawn(|| Msg::Subs(azure::subscriptions().map_err(|e| format!("{e:#}"))));
        self.spawn(move || Msg::Vms(azure::list_vms(&sub).map_err(|e| format!("{e:#}"))));
    }

    /// Lägger in ett svar i tillståndet. Returnerar sant om VM-listan ska hämtas om.
    fn apply(&mut self, msg: Msg) -> bool {
        self.busy = self.busy.saturating_sub(1);
        match msg {
            Msg::Missing => {
                self.stage = Stage::Missing;
                false
            }
            Msg::Checked(Ok(Some(a))) => {
                self.account = Some(a);
                self.stage = Stage::LoggedIn;
                self.error = None;
                true
            }
            Msg::Checked(Ok(None)) => {
                self.account = None;
                self.stage = Stage::LoggedOut;
                false
            }
            Msg::Checked(Err(e)) => {
                self.stage = Stage::LoggedOut;
                self.error = Some(trf(format!(
                    "Kunde inte läsa inloggningen: {e}. Prova Logga in igen."
                )));
                false
            }
            Msg::Subs(Ok(s)) => {
                self.subs = s;
                false
            }
            Msg::Subs(Err(e)) => {
                self.error = Some(trf(format!(
                    "Kunde inte hämta prenumerationerna: {e}. Tryck på Uppdatera."
                )));
                false
            }
            Msg::Vms(Ok(v)) => {
                self.vms = v;
                self.vms_loaded = true;
                self.error = None;
                false
            }
            Msg::Vms(Err(e)) => {
                self.vms_loaded = true;
                self.error = Some(trf(format!(
                    "Kunde inte hämta VM:arna: {e}. Kontrollera att du är inloggad och tryck på Uppdatera."
                )));
                false
            }
            Msg::VmAction { key, what, res } => {
                self.pending.remove(&key);
                match res {
                    Ok(()) => true,
                    Err(e) => {
                        self.error = Some(trf(format!("Kunde inte {what} {key}: {e}")));
                        true
                    }
                }
            }
            Msg::LoggedOut(res) => {
                match res {
                    Ok(()) => {
                        self.account = None;
                        self.vms.clear();
                        self.subs.clear();
                        self.vms_loaded = false;
                        self.stage = Stage::LoggedOut;
                        self.error = None;
                    }
                    Err(e) => self.error = Some(trf(format!("Kunde inte logga ut: {e}"))),
                }
                false
            }
        }
    }

    fn poll(&mut self) {
        let mut reload = false;
        while let Ok(m) = self.rx.try_recv() {
            reload |= self.apply(m);
        }
        if let Some(job) = &self.login {
            match job.state() {
                LoginState::Done(a) => {
                    self.login = None;
                    self.account = Some(a);
                    self.stage = Stage::LoggedIn;
                    self.error = None;
                    reload = true;
                }
                LoginState::Failed(e) => {
                    self.login = None;
                    self.error = Some(trf(format!(
                        "Inloggningen misslyckades: {e}. Tryck på Logga in för att försöka igen."
                    )));
                }
                s => self.login_state = s,
            }
        }
        // Efter en lyckad inloggning eller ett start/stopp hämtas listorna om.
        if reload {
            self.load_all();
        }
    }

    fn run_vm_action(&mut self, vm: &AzVm, start: bool) {
        let cfg = AzureConfig {
            subscription: self
                .account
                .as_ref()
                .map(|a| a.subscription_id.clone())
                .unwrap_or_default(),
            resource_group: vm.resource_group.clone(),
            vm_name: vm.name.clone(),
            ..Default::default()
        };
        let k = key(vm);
        self.pending.insert(k.clone());
        let what = if start { "starta" } else { "stoppa" };
        self.spawn(move || {
            let res = if start {
                azure::start_vm(&cfg)
            } else {
                azure::stop_vm(&cfg)
            };
            Msg::VmAction {
                key: k,
                what,
                res: res.map_err(|e| format!("{e:#}")),
            }
        });
    }

    /// Ritar fönstret (om det är öppet). Anropas varje bildruta.
    pub fn show(&mut self, ctx: &egui::Context) -> Option<AzureAction> {
        self.ctx = Some(ctx.clone());
        self.poll();
        if !self.open {
            return None;
        }
        if !self.started {
            self.check();
        }
        if self.busy > 0 || self.login.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if self.stage == Stage::Missing && self.help.is_empty() {
            self.help = azure::install_help().to_string();
        }

        let mut intents: Vec<Intent> = Vec::new();
        let mut open = self.open;
        egui::Window::new(tr("Azure"))
            .open(&mut open)
            .collapsible(false)
            .default_width(760.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .max_height(ctx.content_rect().height() - 120.0)
                    .show(ui, |ui| {
                        self.ui(ui, ctx, &mut intents);
                    });
            });
        self.open = open;

        let mut action = None;
        for i in intents {
            match i {
                Intent::Login => match LoginJob::start() {
                    Ok(j) => {
                        self.login = Some(j);
                        self.login_state = LoginState::Starting;
                        self.error = None;
                    }
                    Err(e) => self.error = Some(trf(format!("Kunde inte starta az: {e:#}"))),
                },
                Intent::CancelLogin => {
                    if let Some(j) = &mut self.login {
                        j.cancel();
                    }
                    self.login = None;
                }
                Intent::Logout => {
                    self.spawn(|| Msg::LoggedOut(azure::logout().map_err(|e| format!("{e:#}"))))
                }
                Intent::Refresh => {
                    self.error = None;
                    self.load_all();
                }
                Intent::Recheck => {
                    self.error = None;
                    self.check();
                }
                Intent::SetSub(id) => {
                    self.vms.clear();
                    self.vms_loaded = false;
                    self.spawn(move || {
                        let r = azure::set_subscription(&id).and_then(|()| azure::account());
                        Msg::Checked(r.map_err(|e| format!("{e:#}")))
                    });
                }
                Intent::Start(vm) => self.run_vm_action(&vm, true),
                Intent::AskStop(k) => self.confirm_stop = Some(k),
                Intent::ConfirmStop(vm) => {
                    self.confirm_stop = None;
                    self.run_vm_action(&vm, false);
                }
                Intent::CancelStop => self.confirm_stop = None,
                Intent::Add(vm) => {
                    let subscription = self
                        .account
                        .as_ref()
                        .map(|a| a.subscription_id.clone())
                        .unwrap_or_default();
                    action = Some(AzureAction::AddToDrawing { vm, subscription });
                }
                Intent::Install => action = Some(AzureAction::InstallAz),
            }
        }
        action
    }

    fn ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, intents: &mut Vec<Intent>) {
        match self.stage {
            Stage::Checking => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Kollar Azure CLI och inloggningen …"));
                });
            }
            Stage::Missing => {
                ui.label(tr("Azure CLI (az) finns inte på den här datorn. Det behövs för att logga in och hitta dina VM:ar i Azure."));
                // Microsofts installationsskript är för Debian och Ubuntu.
                if Packages::detect() == Packages::Apt {
                    if ui.button(tr("Installera Azure CLI")).clicked() {
                        intents.push(Intent::Install);
                    }
                    ui.add_space(4.0);
                    ui.label(tr("Eller installera själv. Kopiera och kör:"));
                } else {
                    ui.label(tr("Installera det själv:"));
                }
                let mut text = self.help.clone();
                ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
                if ui.button(tr("Jag har installerat det, kolla igen")).clicked() {
                    intents.push(Intent::Recheck);
                }
            }
            Stage::LoggedOut => self.ui_login(ui, ctx, intents),
            Stage::LoggedIn => self.ui_vms(ui, intents),
        }
        if let Some(e) = &self.error {
            ui.add_space(6.0);
            ui.colored_label(Color32::from_rgb(235, 90, 90), trl(e));
        }
        ui.add_space(6.0);
        egui::CollapsingHeader::new(tr("Hur fungerar det?")).default_open(false).show(ui, |ui| {
            ui.label(
                tr("Nätlabb sätter upp en krypterad tunnel (WireGuard) från den här datorn till VM:ens publika IP-adress i Azure. \
                 Inuti tunneln går en VXLAN-tunnel, så att Azure-VM:en hamnar på samma switch som resten av labben."),
            );
            ui.label(
                tr("Azure-sidan ordnas med az vm run-command, så du behöver ingen SSH. Nätlabb öppnar också en UDP-port i VM:ens \
                 nätverkssäkerhetsgrupp. Det kostar inget extra, och det fungerar både från en virtuell maskin och bakom en router (NAT)."),
            );
        });
    }

    fn ui_login(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, intents: &mut Vec<Intent>) {
        if self.login.is_none() {
            ui.label(tr(
                "Du är inte inloggad i Azure. Logga in med ditt Microsoft-konto så ser vi dina VM:ar.",
            ));
            if ui.button(tr("Logga in")).clicked() {
                intents.push(Intent::Login);
            }
            return;
        }
        match &self.login_state {
            LoginState::Code { url, code } => {
                ui.label(trf(format!("Öppna {url} och skriv koden:")));
                ui.label(RichText::new(code).size(32.0).monospace().strong());
                ui.horizontal(|ui| {
                    if ui.button(tr("Kopiera koden")).clicked() {
                        ctx.copy_text(code.clone());
                    }
                    if ui.button(tr("Öppna sidan")).clicked() {
                        ctx.open_url(egui::OpenUrl::new_tab(url));
                    }
                });
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Väntar på att du loggar in i webbläsaren …"));
                });
            }
            _ => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Startar inloggningen …"));
                });
            }
        }
        if ui.button(tr("Avbryt")).clicked() {
            intents.push(Intent::CancelLogin);
        }
    }

    fn ui_vms(&mut self, ui: &mut egui::Ui, intents: &mut Vec<Intent>) {
        let acc = self.account.clone();
        if let Some(a) = &acc {
            ui.horizontal_wrapped(|ui| {
                ui.label(trf(format!("Inloggad som {} \u{2013} prenumeration", a.user)));
                egui::ComboBox::from_id_salt("azure_sub")
                    .selected_text(&a.subscription_name)
                    .show_ui(ui, |ui| {
                        for s in &self.subs {
                            if ui.selectable_label(s.id == a.subscription_id, &s.name).clicked()
                                && s.id != a.subscription_id
                            {
                                intents.push(Intent::SetSub(s.id.clone()));
                            }
                        }
                    });
                if ui.button(tr("Uppdatera")).clicked() {
                    intents.push(Intent::Refresh);
                }
                if ui.button(tr("Logga ut")).clicked() {
                    intents.push(Intent::Logout);
                }
                if self.busy > 0 {
                    ui.spinner();
                }
            });
        }
        ui.separator();
        if self.vms.is_empty() {
            if self.vms_loaded {
                ui.label(
                    tr("Inga VM:ar i den här prenumerationen. Skapa en Linux-VM i Azure-portalen (minsta storleken räcker, t.ex. B1s) \
                     och tryck på Uppdatera."),
                );
            } else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Hämtar VM:ar …"));
                });
            }
            return;
        }
        let vms = self.vms.clone();
        egui::Grid::new("azure_vms")
            .striped(true)
            .num_columns(6)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                for h in [
                    tr("Namn"),
                    tr("Resursgrupp"),
                    tr("Läge"),
                    tr("Publik IP"),
                    tr("OS"),
                    "",
                ] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for vm in &vms {
                    let k = key(vm);
                    let busy = self.pending.contains(&k);
                    // Plats och storlek visas när man håller över namnet, så att
                    // tabellen och knapparna får plats i fönstret.
                    ui.label(RichText::new(&vm.name).strong())
                        .on_hover_text(format!("{} i {}", vm.size, vm.location));
                    ui.label(&vm.resource_group);
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                        let c = if vm.running() {
                            Color32::from_rgb(80, 200, 110)
                        } else {
                            Color32::from_gray(130)
                        };
                        ui.painter().circle_filled(r.center(), 4.5, c);
                        ui.label(vm.power_state.trim_start_matches("VM "));
                    });
                    ui.label(if vm.public_ip.is_empty() {
                        "\u{2013}"
                    } else {
                        &vm.public_ip
                    });
                    ui.label(&vm.os_type);
                    ui.horizontal(|ui| {
                        let problem = vm.problem();
                        let add = ui.add_enabled(vm.is_linux(), egui::Button::new(tr("Lägg till")));
                        let add = match &problem {
                            Some(p) => add.on_hover_text(trl(&p)).on_disabled_hover_text(trl(&p)),
                            None => add.on_hover_text(tr(
                                "Lägger VM:en i ritningen, så att du kan dra en kabel till den",
                            )),
                        };
                        if add.clicked() {
                            intents.push(Intent::Add(vm.clone()));
                        }
                        if busy {
                            ui.spinner();
                        } else if vm.running() {
                            if ui.button(tr("Stoppa")).clicked() {
                                intents.push(Intent::AskStop(k.clone()));
                            }
                        } else if ui.button(tr("Starta")).clicked() {
                            intents.push(Intent::Start(vm.clone()));
                        }
                    });
                    ui.end_row();
                }
            });
        for vm in &vms {
            if let Some(p) = vm.problem() {
                ui.colored_label(
                    Color32::from_rgb(235, 190, 80),
                    format!("{}: {}", vm.name, trl(&p)),
                );
            }
        }
        if let Some(k) = self.confirm_stop.clone()
            && let Some(vm) = vms.iter().find(|v| key(v) == k)
        {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(trf(format!(
                    "Stoppa {}? Det stänger av och avallokerar VM:en, så att den inte kostar något.",
                    vm.name
                )));
                ui.horizontal(|ui| {
                    if ui.button(tr("Stoppa")).clicked() {
                        intents.push(Intent::ConfirmStop(vm.clone()));
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        intents.push(Intent::CancelStop);
                    }
                });
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc() -> Account {
        Account {
            user: "a@b.se".into(),
            subscription_id: "s1".into(),
            subscription_name: "Test".into(),
            tenant_id: "t".into(),
        }
    }

    fn vm(name: &str) -> AzVm {
        AzVm {
            name: name.into(),
            resource_group: "rg".into(),
            location: "northeurope".into(),
            size: "Standard_B1s".into(),
            os_type: "Linux".into(),
            power_state: "VM running".into(),
            public_ip: "1.2.3.4".into(),
            private_ip: "10.0.0.4".into(),
        }
    }

    #[test]
    fn checked_transitions() {
        let mut w = AzureWindow::new();
        w.busy = 1;
        assert!(w.apply(Msg::Checked(Ok(Some(acc())))));
        assert_eq!(w.stage, Stage::LoggedIn);
        assert_eq!(w.account().map(|a| a.user.as_str()), Some("a@b.se"));
        w.busy = 1;
        assert!(!w.apply(Msg::Checked(Ok(None))));
        assert_eq!(w.stage, Stage::LoggedOut);
        w.busy = 1;
        w.apply(Msg::Missing);
        assert_eq!(w.stage, Stage::Missing);
        assert_eq!(w.busy, 0);
    }

    #[test]
    fn vms_and_errors() {
        let mut w = AzureWindow::new();
        w.apply(Msg::Vms(Ok(vec![vm("a")])));
        assert_eq!(w.vms().len(), 1);
        assert!(w.vms_loaded);
        w.apply(Msg::Vms(Err("boom".into())));
        assert!(
            w.error
                .as_deref()
                .is_some_and(|e| e.contains("boom") && e.contains("Uppdatera"))
        );
        // Ett lyckat svar rensar felet.
        w.apply(Msg::Vms(Ok(vec![])));
        assert!(w.error.is_none());
    }

    #[test]
    fn vm_action_clears_pending_and_reloads() {
        let mut w = AzureWindow::new();
        w.pending.insert("rg/a".into());
        assert!(w.apply(Msg::VmAction {
            key: "rg/a".into(),
            what: "starta",
            res: Ok(())
        }));
        assert!(w.pending.is_empty());
        w.pending.insert("rg/a".into());
        assert!(w.apply(Msg::VmAction {
            key: "rg/a".into(),
            what: "stoppa",
            res: Err("nej".into())
        }));
        assert!(w.error.as_deref().is_some_and(|e| e.contains("stoppa rg/a")));
    }

    #[test]
    fn logout_clears_state() {
        let mut w = AzureWindow::new();
        w.apply(Msg::Checked(Ok(Some(acc()))));
        w.apply(Msg::Vms(Ok(vec![vm("a")])));
        w.apply(Msg::LoggedOut(Ok(())));
        assert!(w.vms().is_empty());
        assert!(w.account().is_none());
        assert_eq!(w.stage, Stage::LoggedOut);
    }
}
