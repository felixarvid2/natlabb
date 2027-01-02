//! AWS-fönstret: se om `aws` är inloggad, välja profil och region, se sina
//! EC2-instanser och lägga till en i ritningen.
//!
//! Användaren loggar in själv i en terminal; Nätlabb läser aldrig nycklar.
//! Alla anrop till `aws` körs i bakgrundstrådar, som i Azure-fönstret.

use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui::{self, Align2, Color32, RichText};

use super::cloud_table::{self, Cell, Clicked, Row};
use crate::aws::{self, Identity, Instance};
use crate::i18n::{tr, trf, trl};
use crate::model::AwsConfig;

/// Det fönstret ber appen göra.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum AwsAction {
    /// Lägg en AWS-nod för den här instansen i ritningen.
    AddToDrawing {
        instance: Instance,
        profile: String,
        region: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Checking,
    Missing,
    LoggedOut,
    LoggedIn,
}

/// Det en kontroll av inloggningen kom fram till.
struct Checked {
    profiles: Vec<String>,
    region: String,
    identity: Result<Identity, String>,
}

enum Msg {
    Missing,
    Checked(Checked),
    Regions(Vec<String>),
    Instances(Result<Vec<Instance>, String>),
    Power {
        id: String,
        start: bool,
        res: Result<(), String>,
    },
}

enum Intent {
    Recheck,
    Refresh,
    SetProfile(String),
    SetRegion(String),
    Start(Instance),
    AskStop(String),
    ConfirmStop(Instance),
    CancelStop,
    Add(Instance),
}

pub struct AwsWindow {
    pub open: bool,
    stage: Stage,
    started: bool,
    identity: Option<Identity>,
    profiles: Vec<String>,
    /// Vald profil. Tom = den som gäller annars.
    profile: String,
    region: String,
    regions: Vec<String>,
    instances: Vec<Instance>,
    loaded: bool,
    error: Option<String>,
    busy: usize,
    /// Byte av profil eller region gör äldre svar ogiltiga.
    generation: u64,
    pending: HashSet<String>,
    confirm_stop: Option<String>,
    tx: Sender<(u64, Msg)>,
    rx: Receiver<(u64, Msg)>,
    ctx: Option<egui::Context>,
}

impl Default for AwsWindow {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        AwsWindow {
            open: false,
            stage: Stage::Checking,
            started: false,
            identity: None,
            profiles: Vec::new(),
            profile: String::new(),
            region: String::new(),
            regions: Vec::new(),
            instances: Vec::new(),
            loaded: false,
            error: None,
            busy: 0,
            generation: 0,
            pending: HashSet::new(),
            confirm_stop: None,
            tx,
            rx,
            ctx: None,
        }
    }
}

impl AwsWindow {
    /// Senast hämtade instanser (tom innan någon är inloggad).
    pub fn instances(&self) -> &[Instance] {
        &self.instances
    }

    pub fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    /// `None` = ännu inte kontrollerat.
    pub fn logged_in(&self) -> Option<bool> {
        match self.stage {
            Stage::Checking => None,
            Stage::LoggedIn => Some(true),
            Stage::Missing | Stage::LoggedOut => Some(false),
        }
    }

    pub fn installed(&self) -> bool {
        self.stage != Stage::Missing
    }

    pub fn loading(&self) -> bool {
        self.busy > 0
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// Kontrollerar inloggningen första gången någon behöver den.
    pub fn ensure(&mut self) {
        if !self.started {
            self.check();
        }
    }

    pub fn refresh(&mut self) {
        if self.stage == Stage::LoggedIn {
            self.load();
        } else {
            self.check();
        }
    }

    fn spawn(&mut self, f: impl FnOnce() -> Msg + Send + 'static) {
        self.busy += 1;
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        let generation = self.generation;
        std::thread::spawn(move || {
            let m = f();
            let _ = tx.send((generation, m));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn check(&mut self) {
        self.started = true;
        self.stage = Stage::Checking;
        self.error = None;
        let (profile, region) = (self.profile.clone(), self.region.clone());
        self.spawn(move || {
            if !aws::installed() {
                return Msg::Missing;
            }
            let region = if region.is_empty() {
                aws::configured_region(&profile).unwrap_or_default()
            } else {
                region
            };
            Msg::Checked(Checked {
                profiles: aws::profiles().unwrap_or_default(),
                identity: aws::identity(&profile, &region).map_err(|e| format!("{e:#}")),
                region,
            })
        });
    }

    fn load(&mut self) {
        let (p, r) = (self.profile.clone(), self.region.clone());
        if self.regions.is_empty() {
            let (p, r) = (p.clone(), r.clone());
            self.spawn(move || Msg::Regions(aws::regions(&p, &r).unwrap_or_default()));
        }
        self.spawn(move || Msg::Instances(aws::list_instances(&p, &r).map_err(|e| format!("{e:#}"))));
    }

    /// Lägger in ett svar. Returnerar sant om listan ska hämtas om.
    fn apply(&mut self, generation: u64, msg: Msg) -> bool {
        self.busy = self.busy.saturating_sub(1);
        if let Msg::Power { id, start, res } = msg {
            self.pending.remove(&id);
            if let Err(e) = res {
                self.error = Some(if start {
                    trf(format!("Kunde inte starta {id}: {e}"))
                } else {
                    trf(format!("Kunde inte stoppa {id}: {e}"))
                });
            }
            return true;
        }
        if generation != self.generation {
            return false;
        }
        match msg {
            Msg::Missing => {
                self.stage = Stage::Missing;
                false
            }
            Msg::Checked(c) => {
                self.profiles = c.profiles;
                self.region = c.region;
                match c.identity {
                    Ok(i) => {
                        self.identity = Some(i);
                        self.stage = Stage::LoggedIn;
                        self.error = None;
                        true
                    }
                    Err(e) => {
                        self.identity = None;
                        self.instances.clear();
                        self.loaded = false;
                        self.stage = Stage::LoggedOut;
                        self.error = Some(e);
                        false
                    }
                }
            }
            Msg::Regions(r) => {
                self.regions = r;
                false
            }
            Msg::Instances(Ok(v)) => {
                self.instances = v;
                self.loaded = true;
                false
            }
            Msg::Instances(Err(e)) => {
                self.loaded = true;
                self.error = Some(trf(format!(
                    "Kunde inte hämta instanserna: {e}. Kontrollera region och inloggning och tryck på Uppdatera."
                )));
                false
            }
            Msg::Power { .. } => false,
        }
    }

    /// Tar emot svaren. Anropas varje bildruta, även när fönstret är stängt.
    pub fn poll(&mut self) {
        let mut reload = false;
        while let Ok((g, m)) = self.rx.try_recv() {
            reload |= self.apply(g, m);
        }
        if reload {
            self.load();
        }
    }

    /// Börjar om med en annan profil eller region.
    fn choose(&mut self, profile: String, region: String) {
        self.generation += 1;
        self.profile = profile;
        self.region = region;
        self.regions.clear();
        self.instances.clear();
        self.loaded = false;
        self.confirm_stop = None;
        self.check();
    }

    fn power(&mut self, i: &Instance, start: bool) {
        let cfg = AwsConfig {
            profile: self.profile.clone(),
            region: self.region.clone(),
            instance_id: i.id.clone(),
            ..Default::default()
        };
        self.pending.insert(i.id.clone());
        let id = i.id.clone();
        self.spawn(move || {
            let res = if start {
                aws::start_instance(&cfg)
            } else {
                aws::stop_instance(&cfg)
            };
            Msg::Power {
                id,
                start,
                res: res.map_err(|e| format!("{e:#}")),
            }
        });
    }

    /// Ritar fönstret (om det är öppet). Anropas varje bildruta.
    pub fn show(&mut self, ctx: &egui::Context) -> Option<AwsAction> {
        self.ctx = Some(ctx.clone());
        self.poll();
        if !self.open {
            return None;
        }
        self.ensure();
        if self.busy > 0 {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        let mut intents: Vec<Intent> = Vec::new();
        let mut open = self.open;
        egui::Window::new("AWS")
            .open(&mut open)
            .collapsible(false)
            .default_width(780.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .max_height(ctx.content_rect().height() - 120.0)
                    .show(ui, |ui| self.ui(ui, &mut intents));
            });
        self.open = open;

        let mut action = None;
        for i in intents {
            match i {
                Intent::Recheck => self.check(),
                Intent::Refresh => {
                    self.error = None;
                    self.load();
                }
                Intent::SetProfile(p) => self.choose(p, String::new()),
                Intent::SetRegion(r) => self.choose(self.profile.clone(), r),
                Intent::Start(i) => self.power(&i, true),
                Intent::AskStop(id) => self.confirm_stop = Some(id),
                Intent::ConfirmStop(i) => {
                    self.confirm_stop = None;
                    self.power(&i, false);
                }
                Intent::CancelStop => self.confirm_stop = None,
                Intent::Add(instance) => {
                    action = Some(AwsAction::AddToDrawing {
                        instance,
                        profile: self.profile.clone(),
                        region: self.region.clone(),
                    });
                }
            }
        }
        action
    }

    fn ui(&mut self, ui: &mut egui::Ui, intents: &mut Vec<Intent>) {
        if self.stage != Stage::Missing {
            self.ui_choice(ui, intents);
        }
        match self.stage {
            Stage::Checking => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Kollar AWS CLI och inloggningen …"));
                });
            }
            Stage::Missing => {
                ui.label(trl(aws::install_help()));
                if ui.button(tr("Jag har installerat det, kolla igen")).clicked() {
                    intents.push(Intent::Recheck);
                }
            }
            Stage::LoggedOut => {
                ui.label(tr("Du är inte inloggad i AWS."));
                ui.label(trl(aws::login_help()));
                ui.horizontal(|ui| {
                    if ui.button(tr("Kopiera aws sso login")).clicked() {
                        ui.ctx().copy_text("aws sso login".into());
                    }
                    if ui.button(tr("Jag har loggat in, kolla igen")).clicked() {
                        intents.push(Intent::Recheck);
                    }
                });
            }
            Stage::LoggedIn => self.ui_instances(ui, intents),
        }
        if let Some(e) = &self.error {
            ui.add_space(6.0);
            ui.colored_label(Color32::from_rgb(235, 90, 90), trl(e));
        }
        ui.add_space(6.0);
        ui.colored_label(
            Color32::from_rgb(235, 190, 80),
            tr("Startade instanser kostar pengar hos AWS. Även avstängda kan kosta för diskar och fasta publika adresser."),
        );
        egui::CollapsingHeader::new(tr("Hur fungerar det?"))
            .default_open(false)
            .show(ui, |ui| {
                ui.label(tr(
                    "Nätlabb sätter upp en krypterad tunnel (WireGuard) från den här datorn till instansens publika IP-adress. \
                     Inuti tunneln går en VXLAN-tunnel, så att instansen hamnar på samma switch som resten av labben.",
                ));
                ui.label(tr(
                    "Instansen ordnas med SSM (aws ssm send-command), så du behöver ingen SSH. Den måste ha en roll med \
                     AmazonSSMManagedInstanceCore. Vid Anslut frågar programmet innan det öppnar en UDP-port i säkerhetsgruppen.",
                ));
            });
    }

    fn ui_choice(&mut self, ui: &mut egui::Ui, intents: &mut Vec<Intent>) {
        ui.horizontal_wrapped(|ui| {
            ui.label(tr("Profil"));
            let shown = if self.profile.is_empty() {
                tr("standard").to_string()
            } else {
                self.profile.clone()
            };
            egui::ComboBox::from_id_salt("aws_profile")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    let all = std::iter::once(String::new()).chain(self.profiles.iter().cloned());
                    for p in all {
                        let label = if p.is_empty() {
                            tr("standard").to_string()
                        } else {
                            p.clone()
                        };
                        if ui.selectable_label(p == self.profile, label).clicked() && p != self.profile {
                            intents.push(Intent::SetProfile(p));
                        }
                    }
                });
            ui.label(tr("Region"));
            let shown = if self.region.is_empty() {
                tr("ingen").to_string()
            } else {
                self.region.clone()
            };
            egui::ComboBox::from_id_salt("aws_region")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    for r in &self.regions {
                        if ui.selectable_label(*r == self.region, r).clicked() && *r != self.region {
                            intents.push(Intent::SetRegion(r.clone()));
                        }
                    }
                });
            if self.stage == Stage::LoggedIn && ui.button(tr("Uppdatera")).clicked() {
                intents.push(Intent::Refresh);
            }
            if self.busy > 0 {
                ui.spinner();
            }
        });
        if let Some(i) = &self.identity
            && self.stage == Stage::LoggedIn
        {
            ui.label(trf(format!("Inloggad i konto {} som {}", i.account, i.arn)));
        }
        ui.separator();
    }

    fn ui_instances(&mut self, ui: &mut egui::Ui, intents: &mut Vec<Intent>) {
        if self.instances.is_empty() {
            if self.loaded {
                ui.label(tr(
                    "Inga instanser i den här regionen. Välj en annan region eller skapa en Linux-instans i AWS-konsolen.",
                ));
            } else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Hämtar instanser …"));
                });
            }
            return;
        }
        let list = self.instances.clone();
        let rows: Vec<Row> = list
            .iter()
            .map(|i| Row {
                name: i.label().chars().take(28).collect(),
                hover: format!("{} i {}, {}", i.id, i.zone, i.instance_type),
                cells: vec![
                    Cell::State(i.state.clone()),
                    Cell::Text(i.instance_type.clone()),
                    Cell::Text(i.public_ip.clone()),
                    Cell::Text(i.private_ip.clone()),
                    Cell::Text(i.vpc_id.clone()),
                    Cell::Text(i.system.clone()),
                ],
                running: i.running(),
                can_add: i.is_linux(),
                problem: i.problem(),
                busy: self.pending.contains(&i.id),
            })
            .collect();
        let headers = [
            tr("Namn"),
            tr("Läge"),
            tr("Typ"),
            tr("Publik IP"),
            tr("Privat IP"),
            "VPC",
            tr("System"),
        ];
        let add_hover = tr("Lägger instansen i ritningen, så att du kan dra en kabel till den");
        match cloud_table::show(ui, "aws_instances", &headers, &rows, add_hover) {
            Some(Clicked::Add(n)) => intents.push(Intent::Add(list[n].clone())),
            Some(Clicked::Start(n)) => intents.push(Intent::Start(list[n].clone())),
            Some(Clicked::Stop(n)) => intents.push(Intent::AskStop(list[n].id.clone())),
            None => {}
        }
        for i in &list {
            if let Some(p) = i.problem() {
                ui.colored_label(
                    Color32::from_rgb(235, 190, 80),
                    format!("{}: {}", i.label(), trl(&p)),
                );
            }
        }
        if let Some(id) = self.confirm_stop.clone()
            && let Some(i) = list.iter().find(|i| i.id == id)
        {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(trf(format!(
                    "Stoppa {}? Diskarna kostar fortfarande, och den publika adressen byts vid nästa start.",
                    i.label()
                )));
                ui.horizontal(|ui| {
                    if ui.button(RichText::new(tr("Stoppa"))).clicked() {
                        intents.push(Intent::ConfirmStop(i.clone()));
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

    fn checked(identity: Result<Identity, String>) -> Msg {
        Msg::Checked(Checked {
            profiles: vec!["default".into()],
            region: "eu-north-1".into(),
            identity,
        })
    }

    fn who() -> Identity {
        Identity {
            account: "123456789012".into(),
            arn: "arn:aws:iam::123456789012:user/anna".into(),
            user_id: "A".into(),
        }
    }

    #[test]
    fn inloggning_och_lista() {
        let mut w = AwsWindow::default();
        assert_eq!(w.logged_in(), None);
        assert!(w.apply(0, checked(Ok(who()))));
        assert_eq!(w.logged_in(), Some(true));
        assert_eq!(w.region(), "eu-north-1");
        w.apply(0, Msg::Instances(Ok(vec![Instance::default()])));
        assert_eq!(w.instances().len(), 1);
        assert!(!w.apply(0, checked(Err("utgången".into()))));
        assert_eq!(w.logged_in(), Some(false));
        assert!(w.instances().is_empty() && w.identity().is_none());
        w.apply(0, Msg::Missing);
        assert!(!w.installed());
    }

    #[test]
    fn gamla_svar_slangs() {
        let mut w = AwsWindow {
            generation: 2,
            ..Default::default()
        };
        w.apply(1, Msg::Instances(Ok(vec![Instance::default()])));
        assert!(w.instances().is_empty());
        w.pending.insert("i-1".into());
        assert!(w.apply(
            1,
            Msg::Power {
                id: "i-1".into(),
                start: true,
                res: Err("nej".into())
            }
        ));
        assert!(w.pending.is_empty() && w.error.as_deref().is_some_and(|e| e.contains("nej")));
    }
}
